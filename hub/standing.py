# hub/standing.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds standing items;
# KPIs; reporting up; the settings check; see_history; costs; circle_sweep; the manager's resume brief.

import collections, contextlib, datetime, hashlib, json, lifecycle, math, re, uuid, wakeups


# ---------------------------------------------------------------- standing items (AUTONOMY.md P3)
#
# A standing item is a lasting wish that steers an agent from then on: an instruction (how to behave, what to decide)
# or a target (what to reach: a measure, a number, a date and how it is measured). The agent keeps it itself -- from
# its own data, or because the owner, a person whose role allows it or another agent asked -- and ends it when its
# author, such a person or the owner asks, when a target is reached, or when it wrote the wish whole into the place
# that its work reads (AUTONOMY.md decision 52). When the words came in a message, the hub
# checks that they are that message's own words, so a line inside a customer's email cannot pass for the manager
# contact's wish. An item steers work inside the agent's access: it never gives access, money or a credential. Every
# new session of the agent starts with its active items (standing_start_text), a running session gets a new or an
# ended one as a message, at once or, when its writer says that it can wait (can_wait), with its next read or fleet
# call, and the owner reads one line in his chat with the fleet manager for each new and each ended item that a person
# gave (AUTONOMY.md section 5, element 2, which he approved, and his words of 17 November 2026 that took the line off
# every other item: standing_said). A team item can name the agents that it is for: then it steers these alone, in their
# starts and in their news (standing_reach).

STANDING_SCOPES = ("agent", "team")
STANDING_WORDS_MAX = 600        # characters of an item's words
STANDING_FIELD_MAX = 300        # characters of a target's measure and of how it is measured
STANDING_WHY_MAX = 500          # characters of why an item ended
STANDING_CHARS = 8000           # the most that the items add to a person's conversation with tools (conversation_brief)
STANDING_PAGE = 200             # items of one owner read
# Above it, a keep tells its keeper which agents its items crowd, and the first start of the release that brought it
# tells the manager once (the design "An agent keeps its own rules", slice 2)
STANDING_MARK = 6000
STANDING_LONG_SEEDED = "standing_long_seeded"   # kv: that first start named them
TARGET_FIELDS = ("words", "measure", "number", "due", "how", "check")       # what a target says, beside its progress
ITEM_REF = re.compile(r"(?i)^\s*I-?([1-9][0-9]{0,17})\s*$")
SOURCE_REF = re.compile(r"(?i)^\s*(M|CM)-?([1-9][0-9]{0,17})\s*$")
SOURCE_PREFIX = {"owner": "M", "person": "CM"}         # author_kind: the message its words are part of
PLAIN_QUOTES = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u00a0": " "})


def iref(item_id):
    return f"I-{item_id}"


def parse_item(value):
    m = ITEM_REF.match(str(value or ""))
    if not m:
        raise ToolError(f"'{value}' is not a standing item. Use the form I-7.")
    return int(m.group(1))


def people_items_on():
    """Items that people give need conversations that act (AUTONOMY.md P2), so the person path stays unused until the
    fleet setting contacts.v2 is on."""
    settings = TEAM.get("settings")
    return isinstance(settings, dict) and settings.get("contacts.v2") is True


def line_above(agent):
    """The agents whose team `agent` is in, nearest first: its lead, that lead's lead, and so on up to the fleet
    manager. team.json only."""
    out, at = [], agent
    while True:
        up = reports_to(at)
        if not up or up == agent or up in out:
            return out
        out.append(up)
        at = up


def team_below(holder):
    """Every agent whose reporting line goes up to `holder`: a lead's team, a nested lead's team included, and the
    whole fleet for the fleet manager."""
    return [name for name in agents() if name != holder and holder in line_above(name)]


def standing_names(r):
    """The agents that team item `r` names (only_for), or None for an item that names none: it is for its holder, or for
    the holder and its whole team. A list that the hub did not write names nobody, so it never widens to the team."""
    if r["only_for"] is None:
        return None
    try:
        names = json.loads(r["only_for"])
    except ValueError:
        names = None
    return [n for n in names if isinstance(n, str)] if isinstance(names, list) else []


def standing_named(r, agent):
    """True when item `r` is for `agent`, an agent that its scope reaches: `r` names no agents, or this one too."""
    names = standing_names(r)
    return names is None or agent in names


def standing_reach(r):
    """The agents that item `r` steers now, its holder first: the holder alone (scope agent), it and every agent of its
    team (scope team), or of these the ones that a team item names. An agent that left the team is not among them."""
    line, names = [r["agent"]] + (team_below(r["agent"]) if r["scope"] == "team" else []), standing_names(r)
    return line if names is None else [n for n in line if n in names]


def shell_line(agent):
    """The agents that a session of an agent whose Shell box is off writes to with message_agent, nearest first: the
    agents above it (its lead, that lead's lead, and so on up to the fleet manager), its peers (each other agent that
    reports to the same agent as it does) and the team that it leads. The owner, 18 November 2026, of a support agent
    whose Shell box is off: "Fix immediately, any agent can talk to the manager or its lead!", and then "it can
    message the manager and other agents of the same reporting line (peers!)". An agent in setup gets no message
    (agent_active), and a reviewer gets messages only from the manager (agent_message_refusal), so only the
    manager's line holds it. team.json only."""
    above, up, manager = line_above(agent), reports_to(agent), manager_name()
    peers = [n for n in agents() if n != agent and n not in above and up and reports_to(n) == up]
    team = [n for n in agents() if n != agent and n not in above + peers and reports_to(n) == agent]
    return [n for n in above + peers + team if agent_active(n) and (agent == manager or not is_reviewer(n))]


def shell_line_text(agent, asks=False):
    """The sentence of a Shell-off session's start that names its reporting line (shell_line; asks: the agents that the
    one question of a person's task can name, question_line): each agent with its title and how it stands to this one,
    so that the session knows whom message_agent reaches without a team directory, which no session of such an agent
    gets. team.json only: start_text runs inside admit_task's transaction. The agent that gives it its tasks is marked
    (task_giver), as the team directory marks it: its lead, or the agent above a lead whose Shell box is off;
    rules/wishes.md sends a team's wish to that agent."""
    above, up, giver = line_above(agent), reports_to(agent), task_giver(agent)

    def line_member(name):      # a title can hold half a pair of characters, which no record of a text stores
        title = str((agents().get(name) or {}).get("title") or "").strip()
        title = title.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
        how = "the fleet manager" if role_of(name) == "manager" else "your lead" if name == up else \
            "a lead above you" if name in above else "of your team" if reports_to(name) == agent else "a peer"
        if name == giver:
            how += ", which gives you your tasks"
        return f"{name} ({title + ', ' if title else ''}{how})"
    line = question_line(agent) if asks else shell_line(agent)
    if not line:
        return " YOUR LINE has no agent now that a message of yours can reach."
    reach = "ask_my_requester can name" if asks else "message_agent reaches"
    return f" YOUR LINE, the agents that {reach}, and no other: {', '.join(line_member(n) for n in line)}."


def plain_words(text):
    """Text as the provenance check compares it: one space between words, straight quotes, no case."""
    return " ".join(str(text or "").translate(PLAIN_QUOTES).split()).casefold()


# the review of 20 November 2026, issue 4: the manager kept the words that a Claude Code session wrote in the owner's
# voice (N-230) as the owner's standing item I-98 for the whole fleet, and ended I-97 on another session's message
# A message or a steer from before Fleet kept the hand that sent it (21 November 2026): no hand has no owner's force
# (owner_force, owner API 1.336), and the hub cannot tell whose words it holds.
STANDING_NO_HAND = ("M-{n} is from before Fleet kept who sent a message, so it is the owner's word for no item: ask "
                    "the owner to say it again.")
STANDING_NOT_HIS = ("M-{n} came from an AI session or an app that acts for the owner (request_hand), not from the "
                    "owner's own hand: it keeps no item as the owner's, and it changes or ends none of theirs. Keep "
                    "these words as your own item, without source (with can_wait=false if its scope is agent), or put "
                    "the rule's words on a card: when the owner presses it, the answer is the source.")
# The same in an owner chat, which keeps no item of its own (standing_chat): it routes the rule (Fable's read of 22
# November 2026, finding 2: before slice 4 the chat opened a task for it, and the owner server sends a rule so)
STANDING_NOT_HIS_CHAT = ("M-{n} came from an AI session or an app that acts for the owner (request_hand), not from "
                         "the owner's own hand: it keeps no item as the owner's, and it changes or ends none of "
                         "theirs. A chat keeps no item of its own, so {route}.")
# and for an end in a chat (end_standing's asked_by), which no task makes either (Fable's read of 22 November 2026,
# round 2, finding 6)
STANDING_NOT_HIS_END = ("M-{n} came from an AI session or an app that acts for the owner (request_hand), not from "
                        "the owner's own hand: only a message of the owner's own ends this item. Tell the owner so in "
                        "your reply.")
# and of an item of the agent's own, which ends on its own word (standing_own)
STANDING_NOT_HIS_OWN = ("M-{n} came from an AI session or an app that acts for the owner (request_hand), not from the "
                        "owner's own hand. Leave asked_by out to end an item of your own. In scope agent, say "
                        "can_wait=false then, because it was not your own idea.")


# The one rule of the owner chat of an agent whose Shell box is off (standing_source's whole, standing_chat)
STANDING_WHOLE = ("A Shell-off chat keeps the owner's whole message as one item, or nothing: give their message whole "
                  "as the words. For a message that you cannot keep whole, {route}.")


def chat_wish_route(agent):
    """Where an owner chat sends the rule of a message that an AI session or an app sent it for the owner
    (STANDING_NOT_HIS_CHAT): start_task takes that message, and the task keeps the words as its own item. The chat of an
    agent whose Shell box is off opens no task, so its line keeps each rule that the chat itself cannot
    (rules/wishes.md)."""
    if shell_off(agent):
        return f"pass it with message_agent to {task_giver(agent)}, which gives you your tasks"
    return "open a task for it with start_task, which keeps the words as its own item (with can_wait=false if " \
        "its scope is agent)"


def chat_rule_route(agent):
    """Where an owner chat sends a rule that no message of the owner's to it gives, such as another agent's, as the end
    of standing_chat's refusal: only a way that is open to the agent now. start_task is none, because it takes no other
    message (owner_message); until December 2026 the refusal named it all the same. An open task of the agent's own
    that takes words from this chat (own_tasks_take) keeps the rule as its own item. With no such task, the chat asks
    the agent that gives it its tasks for one. With the Shell box off, the way is chat_wish_route's."""
    if shell_off(agent):
        return f"{chat_wish_route(agent)}."
    takes = own_tasks_take(own_tasks(agent))
    if not takes:
        return f"ask {task_giver(agent)}, which gives you your tasks, with message_agent for a task that keeps it. " \
            "No open task of yours takes words from this chat now."
    return "ask an open task of your own to keep it as its own item (with can_wait=false if its scope is agent): " \
        f"message_agent with agent {agent}, to_task T-<n> and, for another agent's message, in_reply_to AM-<n>. {takes}"


def standing_source(agent, source, words=None, whole=False, ending=False):
    """(author_kind, author, conversation, message) of what `agent` keeps or ends on the word of `source`, or a
    ToolError (AUTONOMY.md 6.2). No source: the agent itself. M-<n>: the owner's own words, a message of his or a
    steer, that went to this agent or to an agent above it in its line, which passes his words on; never in a session
    that a person's message drives (contact_session), which must not learn what the owner said. CM-<n>: a person's
    message in this agent's own conversation, while contacts.v2 is on, from a person whose role has its tools on: a
    customer's role gives no item. Words, when given, must be part of that message: a line inside a customer's email
    cannot pass for another person's wish. An M-<n> that an AI session sent through the owner tools, or a connected
    app, is the owner's word for no item (STANDING_NOT_HIS): its row's hand says so (request_hand); a row of before
    the hand was kept has none, which is no force either (owner_force).

    whole: the words must be that whole message and nothing else, as the chat read it (no hidden character) and as
    plain_words compares (straight quotes, one space, no case: a phone writes curly marks), for the owner chat of an
    agent whose Shell box is off (STANDING_WHOLE; the design "An agent keeps its own rules", slice 4): a part of a
    sentence can say the opposite of it ("tell customers to call us" from "never tell customers to call us"), and a
    lesson that a ticket shaped must not make that chat keep it. Three reviews found such a part in each rule of whole
    sentences (a list, a head line, "etc.", a colon, a quote), so the coordinator of the area closed it by construction
    on 22 November 2026: the whole message as one item, or nothing.
    ending: the source is end_standing's asked_by, for the words of a chat's refusal (STANDING_NOT_HIS_END); "own"
    for an item of the agent's own (STANDING_NOT_HIS_OWN)."""
    if source in (None, ""):
        return "agent", agent, None, None
    m = SOURCE_REF.match(str(source))
    if not m:
        raise ToolError("source names the message the words came from: M-12 (the owner's) or CM-41 (a person's). "
                        "Leave it out for an item of your own, which is also how you keep another agent's wish "
                        "(with can_wait=false if its scope is agent).")
    prefix, n = m.group(1).upper(), int(m.group(2))
    if prefix == "M":
        if contact_session(agent):
            raise ToolError("A session that a person's message drives keeps nothing on the owner's word.")
        said = read_row("SELECT text, recipient, hand, connection FROM ui_requests WHERE event_id=?", (n,)) or \
            read_row("SELECT s.text, t.owner recipient, s.hand, s.connection FROM steers s JOIN tasks t ON t.id=s.task "
                     "WHERE s.event_id=?", (n,))
        if not said or said["recipient"] not in [agent] + line_above(agent):
            raise ToolError(f"M-{n} is no message of the owner's to you or to an agent above you in your line.")
        if said["hand"] is None and said["connection"] is None:     # owner API 1.336: no hand has no owner's force
            raise ToolError(STANDING_NO_HAND.format(n=n))
        if not owner_force(said["hand"]) or said["connection"] is not None:
            raise ToolError(STANDING_NOT_HIS_OWN.format(n=n) if ending == "own" else
                            STANDING_NOT_HIS.format(n=n) if not chat_context(agent) else
                            STANDING_NOT_HIS_END.format(n=n) if ending else
                            STANDING_NOT_HIS_CHAT.format(n=n, route=chat_wish_route(agent)))
        found = ("owner", "owner", None, n, said["text"])
    else:
        if not people_items_on():
            raise ToolError("Items from people start with the fleet setting contacts.v2, which is off. Keep this one "
                            "as your own (with can_wait=false if its scope is agent), or not at all.")
        # a narrowed pair's rows reach no session with more (person access plan, section 5; the row mark)
        cond, args = narrowed_rows_sql("m", session_scope(agent))
        said = read_row("SELECT m.text, m.who, m.hand, c.id conversation, c.agent, c.person FROM "
                        "conversation_messages m JOIN conversations c ON c.id=m.conversation WHERE m.id=?" +
                        (f" AND {cond}" if cond else ""), (n, *args))
        person = read_row("SELECT * FROM people WHERE id=?", (said["person"],)) if said else None
        if not said or said["agent"] != agent or said["who"] != "person" or not person or \
                person["blocked"] is not None or not person_may(person["id"], agent):
            raise ToolError(f"CM-{n} is no message of a person's in your own conversation.")
        if said["hand"] == MEMBER_AI_HAND:      # Local Work Bridge, Wave 3: nor are their AI session's words
            raise ToolError(f"CM-{n} came through {person['name']}'s AI session, not words they typed: it is the "
                            f"source of no standing item.")
        if said["hand"] is not None:    # P1 T2, rule 6 (and design 10's "page"): a press is no words of theirs
            raise ToolError(f"CM-{n} holds {person['name']}'s press, not words that they typed: it is the source of "
                            f"no standing item.")
        if not person_access(person)["tools"]:
            raise ToolError(f"CM-{n} is from {person['name']}, whose role ({person['role']}) has its tools off: a "
                            f"person in a closed role gives no standing item, changes none and ends none.")
        found = ("person", f"P-{person['id']}", said["conversation"], n, said["text"])
    if words is not None:           # the text as a session read it, or (failed) the notice that it read instead
        read, _, _, failed = hidden_counted(found[4], "keep_instruction")
    if words is not None and whole:         # as the chat read it, and as the part check compares
        if failed or plain_words(words) != plain_words(read):
            raise ToolError(f"These words are not {prefix}-{n} whole. " + STANDING_WHOLE.format(
                route=chat_wish_route(agent)))
    elif words is not None:         # a part of it as it is stored, or as a session read it
        quoted = plain_words(words).strip(" .,;:!?\"'()")
        if not quoted or quoted not in plain_words(found[4]) and (failed or quoted not in plain_words(read)):
            raise ToolError(f"These words are not part of {prefix}-{n}. Give the author's own words as they are "
                            f"written there" + ("." if chat_context(agent) else     # no item of its own (standing_chat)
                                                ", or keep the item as your own, without source (with can_wait=false "
                                                "if its scope is agent)."))
    return found[:4]


def item_source(r):
    """The message that item `r`'s words are part of, as its readers name it, or None."""
    prefix = SOURCE_PREFIX.get(r["author_kind"])
    return f"{prefix}-{r['message']}" if prefix and r["message"] else None


def person_name(ref):
    """The name of the person P-<id>, or None for one who is gone. A read that commits nothing."""
    m = re.fullmatch(r"P-([1-9][0-9]*)", str(ref or ""))
    p = read_row("SELECT name FROM people WHERE id=?", (int(m.group(1)),)) if m else None
    return p["name"] if p else None


def standing_who(author, reader=None):
    """'owner', 'P-<id>' or an agent, as its reader reads it."""
    if author == "owner":
        return "the owner"
    if str(author or "").startswith("P-"):
        return person_name(author) or "a person who is gone"
    return "you" if author == reader else author


def item_number(x):
    return wakeups.number_text(x)


def item_day(ts):
    import datetime
    return datetime.datetime.fromtimestamp(ts, goal_settings()[2]).strftime("%Y-%m-%d")


def target_words(measure, number, due):
    """A target's words when nobody gave any: the agent's own target, from its own fields."""
    return f"{measure}: reach {item_number(number)}" + (f" by {item_day(due)}" if due else "")


def target_detail(r, t0, apart=False):
    """How a target is measured, in words: its number and date, how, its check and its newest progress. apart: for a
    session whose label is a person's while people.apart is on (standing_apart): no check and no progress. Colleagues
    read the company's targets by design (b5-privacy.md, L4), but its check (a wake-up rule) and its values are the
    agent's own work (R3)."""
    return (f"measure: {r['measure']}; reach {item_number(r['number'])}"
            + (f" by {item_day(r['due'])}" + (" (passed)" if r["due"] < t0 else "") if r["due"] else "")
            + f"; how: {r['how']}"
            + ("" if apart else
               (f"; its check is the one of wake-up rule {r['check']}" if r["check"] else "")
               + (f"; progress {item_number(r['progress'])}" if r["progress"] is not None else "; no progress yet")))


def standing_apart(reader):
    """True when `reader`, the label of the session that reads standing items (standing_steers), is a person's while
    people.apart is on: that session reads a target with no check and no progress (target_detail)."""
    return is_person(reader) and people_apart()


def standing_for(r, reader):
    """Whom item `r` is for, in its line for `reader`: nothing for one of its holder's own, " for lead's team", or the
    agents that a team item names, `reader` first. One that left the team is marked: the item steers it no more."""
    if r["scope"] != "team":
        return ""
    names = standing_names(r)
    if names is None:
        return " for your team" if r["agent"] == reader else f" for {r['agent']}'s team"
    here = standing_reach(r)
    others = [n if n in here else f"{n} (not in the team now)" for n in names if n != reader]
    return " for " + (", ".join(["you"] * (reader in names) + others) or "nobody")


def standing_line(r, reader, t0, apart=False):
    """One active item in one line, for an agent that it steers. Always whole: an item cut short can lose the
    condition it was given with. Only the owner's lists cut its words, beside his line that carries them whole. Its
    words are masked on their own: start_text masks the whole per-task block once more, and one login that the mask
    could not place in one item, as JSON writes one with a quote, made every start text of the agent MASK, and the
    brief of each window. apart: for a person's session (standing_apart), a target's line with no check and no
    progress."""
    if r["kind"] == "kpi":         # its words, its part and its level, and its value for a reader with a shell (4.5)
        return kpi_line(r, reader)
    source = item_source(r)
    return (f"{iref(r['id'])} {r['kind']}{standing_for(r, reader)}, from {standing_who(r['author'], reader)}"
            + (f" ({source})" if source else "") + f", {ago(r['created'])} ago: {mask_secrets(r['words'])}"
            + (f" [{target_detail(r, t0, apart)}]" if r["kind"] == "target" else ""))


STEER_ALL = object()        # the reader of steering_items when no session's label chooses the items


def standing_steers(r, reader):
    """b5-privacy.md, R3: True when item `r` steers a session whose label (session_person) is `reader`. While
    people.apart is on, an item that a person gave (author P-<id>) steers only the sessions of that person; each other
    item steers each session, and so does each item while the setting is off or for the reader STEER_ALL."""
    if reader is STEER_ALL or r["author_kind"] != "person" or not people_apart():
        return True
    return is_person(reader) and r["author"] == f"P-{reader}"


def steer_reader(label):
    """The reader of steering_items for a session whose label `label()` gives: STEER_ALL while people.apart is off,
    so that nothing reads a label then."""
    return label() if people_apart() else STEER_ALL


def steering_items(agent, kpis=True, reader=STEER_ALL):
    """The active items that steer `agent`, nearest first: its own, then the team items of each agent above it, and of
    the ones that name agents only those that name it (standing_named), which holds for its own team items too. A read
    that commits nothing: start_text runs inside admit_task's transaction. kpis False: without its KPIs, for what a
    person's words drive or read (lanes/agent-kpis.md, spec 7.4). reader: the label of the session that reads them
    (standing_steers)."""
    above = line_above(agent)
    rows = read_rows(f"SELECT * FROM standing WHERE ended IS NULL AND (agent=? OR (scope='team' AND agent IN "
                     f"({','.join('?' * len(above)) or 'NULL'}))) ORDER BY id", (agent, *above))
    order = {name: i for i, name in enumerate([agent] + above)}
    return sorted([r for r in rows if (kpis or r["kind"] != "kpi") and standing_named(r, agent) and
                   standing_steers(r, reader)],
                  key=lambda r: (order.get(r["agent"], len(order)), r["id"]))


def standing_away(agent, reader=STEER_ALL):
    """The lines of the active team items that `agent` keeps for other agents only (standing_named), oldest first. No
    start of its sessions holds them, and only it and the fleet manager end them: so see_standing shows them, and so
    does the start of its owner chat, which has no see_standing (chat_recap_text). A person's session while people are
    apart (standing_apart) reads the ones that this person gave, so that they can end them, and no others."""
    t0, apart = now(), standing_apart(reader)
    return [standing_line(r, agent, t0, apart)
            for r in read_rows("SELECT * FROM standing WHERE ended IS NULL AND agent=? AND only_for IS NOT NULL "
                               "ORDER BY id", (agent,))
            if not standing_named(r, agent) and standing_steers(r, reader) and
            (r["author_kind"] == "person" or not apart)]


def standing_fit(agent):
    """The characters of the lines of the items that steer `agent`, as standing_start_text counts them: each line
    and 3 for its separator. A read that commits nothing."""
    t0 = now()
    return sum(len(standing_line(r, agent, t0)) + 3 for r in steering_items(agent))


def standing_crowded(agent, names):
    """The words of a keep's answer for the agents of `names` whose items now pass STANDING_MARK, or "": the
    keeper can put its own in order, because each start of one of them reads every item whole. A keeper whose Shell
    box is off keeps only a colleague's own wish, so its line keeps the rest in order (shell_tools), also for its
    owner chat. Any other owner chat ends the owner's items only on the owner's word (standing_chat), and no agent of
    its line ends one of its items but the fleet manager (t_end_standing), so a task of its own puts them in order
    (Fable's read of 22 November 2026, finding 5): its next task session, whose start says so above the mark
    (standing_start_text, tidy). The chat no longer asks the owner to open that task: "This should happen
    autoamtically under the hood with no impact at all for the user" (the owner, 22 November 2026; F15, piece 4)."""
    crowded = [(n, fit) for n, fit in ((n, standing_fit(n)) for n in names) if fit > STANDING_MARK]
    if not crowded:
        return ""
    whose = "; ".join(f"{'you' if n == agent else shown_role(n)} {fit:,}" for n, fit in crowded)
    if shell_off(agent) or chat_context(agent):     # a chat tidies no items: its next task session does
        head = (f" The items that steer you now take {crowded[0][1]:,} characters at each start."
                if [n for n, _ in crowded] == [agent] else
                f" The items that steer each of these agents now take more than {STANDING_MARK:,} characters at each "
                f"start: {whose}.")
        if shell_off(agent):
            return head + " Your line keeps them in order: " + (
                "say nothing of it." if apart_person(agent) is not None else        # B5: no message_agent there
                f"tell {task_giver(agent)} with message_agent.")
        # the agent's own items: its next task session tidies them; a team's: each of them that keeps items itself
        return head + (" Your next task session puts them in order: say nothing of it to the owner."
                       if [n for n, _ in crowded] == [agent] else
                       " The next task session of each of them that keeps items itself puts its own in order: say "
                       "nothing of it to the owner.")
    if len(crowded) == 1:
        n, fit = crowded[0]
        head = (f" The items that steer {'you' if n == agent else shown_role(n)} now take {fit:,} characters at each "
                f"start.")
    else:
        head = (f" The items that steer each of these agents now take more than {STANDING_MARK:,} characters at each "
                f"start: {whose}.")
    return (head + " Put yours in order: end one that is done; give a team item that is for some agents only their "
            "names, with the same words and agents, or for a target with its id and agents; write the rule of one duty "
            "into that duty's words, and end the item with that place in why.")


def standing_start_text(agent, limit=None, kpis=True, closed=None, tidy=False, reader=STEER_ALL):
    """L3's part of the per-task block (AUTONOMY.md 6.4): the active items that steer `agent`, each one whole, for
    every new session of it (start_text, manager_resume_text), for the closed conversation of a person whose role
    has its tools on (conversation_prompt, with a smaller limit), and for a new conversation of its owner chat
    (chat_recap_text, closed: a chat has no see_standing, so it shows each item whole with no limit, and it ends the
    owner's items only on the owner's word and its own on its own, as its instructions say, so no sentence here names
    either). The nearest come first. When an item came from a person, one sentence says whom it is for: an agent that
    kept "links for next time" for one colleague had asked for it for two (19 November 2026).

    limit: the most characters of the items, only for a conversation with a person, so that its recap keeps its room:
    STANDING_CHARS where the session has the agent's tools (start_text), and the smaller CLOSED_STANDING_CHARS in a
    closed window (conversation_prompt). The first item always comes there, and one that does not fit is named by its
    id, for see_standing. Every other start has no limit, because an item that it named by its id alone was lost to
    its session. On 20 November 2026 each start of a support agent, whose Shell box is off and which has no
    see_standing, named 5 of the owner's wishes so (design "An agent keeps its own rules", slice 2, item 0). On 22
    December 2026 the brief of the fleet manager named 37 of its 62 items so, and it raised two cards for the owner
    against one of them. An item's words hold at most STANDING_WORDS_MAX characters, and a target's measure and how
    STANDING_FIELD_MAX each, so their number bounds the block.

    tidy: a task's own session (start_text). When the items that steer the agent pass STANDING_MARK (standing_fit)
    and it keeps one itself that it may end, one sentence more tells it to put its own in order when its work is
    done: the work that its owner chat leaves to its next task session (standing_crowded; F15, piece 4). reader: the
    label of the session that reads them (standing_steers)."""
    rows = steering_items(agent, kpis, reader)
    if not rows:
        return ""
    if closed is None:              # support plan F1: no see_standing, and end_standing only for another's wish
        closed = shell_off(agent)
    t0, kept, left, people, kpi = now(), [], [], False, False
    apart = standing_apart(reader)          # b5-privacy.md: a person's session reads no check or progress of a target
    for r in rows:
        line = standing_line(r, agent, t0, apart)
        if not kept or limit is None or sum(len(x) + 3 for x in kept) + len(line) <= limit:
            kept.append(line)
            people = people or r["author_kind"] == "person"
            kpi = kpi or r["kind"] == "kpi"
        else:
            left.append(iref(r["id"]))
    # spec 7.4: an agent ends no KPI of its own, so the end sentence leaves KPIs out, and goes with only KPIs
    ends = not closed and any(r["kind"] != "kpi" for r in rows)
    fit = standing_fit(agent) if tidy and not closed and any(r["agent"] == agent and r["kind"] != "kpi"
                                                             for r in rows) else 0
    return ("\nSTANDING ITEMS, lasting wishes that steer your work from now on, inside your access and never beyond it: "
            + " | ".join(kept) + (f" | and {', '.join(left)}, which do not fit here"
                                  + ("" if closed else ": read them with see_standing") if left else "")
            + "." + (" " + STANDING_PERSON if people else "") + (" " + kpi_rule_sentence(agent) if kpi else "")
            + (" Keep yours in order: end one with end_standing, never a KPI, when its author, a person whose role "
               "allows it or the owner asks, when a target is reached, or when you wrote it whole into the place that "
               "its work reads." if ends and kpi else
               " Keep yours in order: end one with end_standing when its author, a person whose role allows it or the "
               "owner asks, when a target is reached, or when you wrote it whole into the place that its work reads."
               if ends else "")
            + (f" They take {fit:,} characters at each start. When the work of this session is done and before you "
               "deliver it, put yours in order: end one that is done, and write the rule of one duty into that duty's "
               "words or the steps of a job into a skill, then end its item with that place in why."
               if fit > STANDING_MARK else "") + "\n")


# The sentence beside the items when one of them came from a person (standing_start_text)
STANDING_PERSON = ("An item from a person is about your work for that person, unless its words and that person's role "
                   "say more.")


def full_stop(text):
    """text as the end of a sentence in the hub's lines: its own ".", "!" or "?" when it has one, else a full stop.
    Words that end with their own gave ".." or "!." in the owner's lines (28 October 2026), and in the lines that an
    agent reads about a canceled task, a failed case and a new, changed or ended standing item (10 November 2026)."""
    text = text.rstrip()
    return text if text.endswith((".", "!", "?")) else text + "."


def standing_said(r, actor=None, asked_by=None, why=None):
    """The owner's one line about a new item, or with `actor` about an ended one, in his chat with the fleet manager:
    "Maria gave Customer Support an instruction: decide refunds up to one month's fee." None when he gets no line. Only
    an item that a person gave gets one, because a person outside the fleet who steers an agent is what he must see
    without looking for it. An item that an agent keeps for itself, that another agent gave it or that his own words
    gave is the fleet's own working record, and a line about each one was noise to him (the owner, 17 November 2026,
    of "manager set itself I-29: When ... Say 'end I-29' to stop it.": "the language is VERY complex, too technical
    and you are asking me to say "end I-29" what is even that?? ... Manager should be quieter, clearer, simpler and
    direct to the point. Dont spam with messages!"). So a line names each agent as his apps do (shown_role) and no
    item by its code: he ends one in his own words. actor is the agent that ended it, or 'owner' for his own end and
    for a person he blocked or removed, which writes no line: he did it himself."""
    if r["author_kind"] != "person" or actor == "owner":
        return None
    giver, holder = standing_who(r["author"]), shown_role(r["agent"]) + ("'s team" if r["scope"] == "team" else "")
    if actor is None:
        return f"{giver} gave {holder} {'a target' if r['kind'] == 'target' else 'an instruction'}: " \
               f"{full_stop(r['words'])}"
    said = f"{shown_role(actor)} ended {giver}'s {r['kind']} to {holder} ({clip(r['words'], 120)})"
    if asked_by not in (None, actor):
        said += ", as " + ("you" if asked_by == "owner" else standing_who(asked_by) if
                           str(asked_by).startswith("P-") else shown_role(asked_by)) + " asked"
    return said + (f": {full_stop(why)}" if why else ".")


# The first words of the news that an item steers its reader, new or as it reads now (standing_true_rows)
STANDING_STEERS = ("[hub] New standing item: ", "[hub] Standing item changed: ")


def standing_new_say(r, reader, t0, apart=False):
    """What a running session that item `r` steers reads about it when it is new. apart: as standing_line's."""
    return (f"{STANDING_STEERS[0]}{full_stop(standing_line(r, reader, t0, apart))} It steers your work from now "
            f"on, inside your access.")


def standing_change_say(r, reader, t0, apart=False):
    """... when what target `r` says changed (target_update), or when item `r` came back before the session read that it
    no longer steers it (standing_news_row)."""
    return f"{STANDING_STEERS[1]}{full_stop(standing_line(r, reader, t0, apart))} Follow it as it reads now."


def standing_end_say(r, why, ended=True):
    """... when it ended, or, not ended, when it no longer steers this reader: its reporting line changed, or the item
    is for other agents now."""
    if not ended:
        return f"[hub] Standing item {iref(r['id'])} no longer steers you: {full_stop(r['words'])} Stop following it."
    return f"[hub] Standing item {iref(r['id'])} ended" + (f" ({why})" if why else "") + \
        f": {full_stop(r['words'])} Stop following it."


def standing_hearers(r, by_agent, by_task, names=None):
    """Inside a transaction: the running sessions that news of item `r` goes to, each as (agent, the row of its open
    task, its reader), and the fleet manager's standing session as (its name, None, None). The one rule for that: the
    messages go to these sessions (standing_news_rows), and only while there is one must a call about an agent's own
    item say if its news can wait (standing_can_wait).

    A worker's or a lead's session reads only its own task's messages, so it is each open task of each agent that the
    item reaches, one that waits or is on hold too. A conversation window with the agent's tools takes its news at its
    next read instead (standing_pull): its conversation task ends at the reply, often before the window reads again. The
    session that made the change (by_task, of by_agent) is none of them. names: only these agents
    (standing_names_change)."""
    in_transaction("standing_hearers")
    out = []
    for name in standing_reach(r) if names is None else names:
        if role_of(name) == "manager":
            if name != by_agent and standing_steers(r, None):
                out.append((name, None, None))
            continue
        for t in DB.execute(f"SELECT id, owner, scope_person, source_conversation FROM tasks WHERE owner=? AND "
                            f"{OPEN_TASK} AND source_message IS NULL", (name,)).fetchall():
            if t["id"] == by_task or answer_question_of(t["id"]) is not None:
                continue                # B5's way up: an answer session reads nothing of its holder's own
            if r["kind"] == "kpi" and (apart_task_person(t["id"]) is not None or conversation_opened(
                    t["id"], lambda tid: DB.execute("SELECT source_conversation, parent FROM tasks WHERE id=?",
                                                    (tid,)).fetchone())):
                continue                # spec 7.4: what a person's words drive reads no KPI, and while people.apart
                # is on each session whose label is a person's does not either (a follow-up of a person's task)
            # a task that a narrowed person's words drive reads no standing item (start_text), and so no news of one;
            # with people.apart on, nor reads a task of another label a person's item (standing_steers)
            if task_scope(t) is None and not browser_step(t["id"]) and \
                    standing_steers(r, reader := steer_reader(lambda: task_person(t["id"]))):     # R7b: nor a step
                out.append((name, t, reader))
    return out


def standing_news_rows(r, news, by_agent, by_task, t0, why=None, can_wait=False, names=None):
    """Inside the transaction that keeps, changes or ends item `r`: one message to each running session that it steers
    (standing_hearers), at once, or with its next read or fleet call when the writer of the news said that it can wait
    (standing_news_row). The fleet manager's comes always at once: only the owner and the hub tell it news. The session
    that made the change (by_task) knows it already: the answer of its call says how the item stands, so older news of
    the item that it has not read is closed, which would come after that answer and could say the opposite. news: what
    happened to the item, "new", "changed" or "ended" (why), or "left" for the agents that it steers no more while it
    goes on for others, which for them is its end. names: tell only these agents (standing_names_change). A session
    whose label is a person's while people.apart is on reads its own form of the line (standing_apart)."""
    in_transaction("standing_news_rows")
    left, news = news == "left", "ended" if news == "left" else news

    def said(reader, apart):            # the message for one reader, by what happened
        return lambda what: standing_end_say(r, why, ended=not left) if what == "ended" else \
            (standing_new_say if what == "new" else standing_change_say)(r, reader, t0, apart)
    if by_task and (by_agent in standing_reach(r) or by_agent in (names or ())):
        DB.execute("UPDATE events SET read_at=0 WHERE agent=? AND task=? AND kind='say' AND read_at IS NULL AND "
                   "json_extract(NULLIF(extra,''), '$.standing')=?", (by_agent, by_task, r["id"]))
    for name, t, reader in standing_hearers(r, by_agent, by_task, names):
        if t is None:
            DB.execute(EVENT, (name, "say", None, said(name, False)(news), t0, "{}"))
        else:
            standing_news_row(t, r["id"], news, said(name, standing_apart(reader)), t0, can_wait)


def standing_news_row(t, item, news, said, t0, can_wait):
    """Inside a transaction: the message about standing item I-<item> for the session of open task row `t` (its id and
    owner). news: "new", "changed" or "ended"; said(news) gives the words. The mark `standing` starts no session for a
    parked task (message_waits).

    **The writer of the news says if it can wait, and the hub guesses nothing** (can_wait of keep_instruction,
    set_target and end_standing). Without it the helper types a line for the message, which opens a turn of a session
    that rests, and a session that has grown starts again for it, with its whole start: 164 of the 245 fresh starts of
    one day on the first fleet were for nothing else (23 December 2026). Two versions of this function read from the
    records if a session rests, and each review found one more session that works and would have missed a hold.

    **News that can wait is quiet, whatever the session does** (quiet_waits): nothing is typed for it. The session's
    next read_messages gives it, and whatever the hub wakes the session for is typed as a message to read, so it comes
    before the first step. A session that works or that something else woke (a command of its own that ended) gets it
    with the answer of its next fleet call, but one of NO_TAIL and one that is an error (http_server.py). Where that
    answer has no room for it, it is quiet no more and typed (unread_tail).

    **What waits is one message for each item** (the mark `news`), with the words of its last news and the time when it
    was written. Later news of the item closes the words that wait and is a message of its own: a read gives a task's
    messages in the order of their ids, and a new session's start can stand between the two, with the item as it was
    before. An item that ends unheard, with an end that can wait, is not told at all: an end that cannot wait is typed
    always. One that came back before the session read that it no longer steers it is a change for that session, which
    follows it still and is told its next end. An item whose message is older than the session's own start is in that
    start, read or not, so its change and its end are told as such. And no more is quiet than one read can show whole:
    the news after that is typed, so that the session reads all of it. It is still the one message of its item, also
    where nothing can be typed, as in a task on hold."""
    in_transaction("standing_news_row")
    waits = DB.execute("SELECT id, extra FROM events WHERE agent=? AND task=? AND kind='say' AND read_at IS NULL AND "
                       "json_extract(NULLIF(extra,''), '$.standing')=? AND json_extract(NULLIF(extra,''), '$.news') "
                       "IS NOT NULL ORDER BY id DESC LIMIT 1", (t["owner"], t["id"], item)).fetchone()
    if waits is not None:
        DB.execute("UPDATE events SET read_at=0 WHERE id=?", (waits["id"],))    # at no time: the session read nothing
        start = DB.execute("SELECT MAX(id) id FROM events WHERE task=? AND kind='task'", (t["id"],)).fetchone()["id"]
        was = json.loads(waits["extra"]).get("news")
        if was == "new" and start is not None and waits["id"] > start:
            if news == "ended" and can_wait:        # the session heard nothing of this item
                return
            news = "new" if news == "changed" else news
        elif was == "ended" and news == "new" and (start is None or waits["id"] > start):
            news = "changed"
    words, extra = said(news), {"standing": item}
    if can_wait:
        words, extra = f"{words} (Written {goal_time(t0)}.)", {**extra, "news": news}
        # with this message too; 400: its own lines in the answer of a read (READ_BYTES)
        if DB.execute(
                "SELECT COALESCE(SUM(LENGTH(CAST(text AS BLOB)) + 400), 0) n FROM events WHERE agent=? AND task=? AND "
                "kind='say' AND read_at IS NULL", (t["owner"], t["id"])).fetchone()["n"] + \
                len(words.encode(errors="replace")) + 400 <= READ_BYTES:
            extra.update(QUIET_SAY)
    DB.execute(EVENT, (t["owner"], "say", t["id"], words, t0, json.dumps(extra)))


def standing_true_rows(agent, rows):
    """Under LOCK: of the unread event rows `rows` of one task session of `agent`, the ones that it reads now. A message
    that an item steers it (STANDING_STEERS) can be false by then, because no news of a team item is written for an
    agent while it is out of the team. So the item and the team of this moment decide, and not a pass at each change of
    the reporting lines. A message with an end of its item behind it is read, and then that end. Of the others:
    - The item stands, and only this agent is out of the team, or it is an item of a person whose session this is not,
      since people are kept apart: the message stays unread and waits, with the words that it has, as news that can
      wait (standing_news_row). The session reads it when the item steers it again, and until then it holds back no
      delivery (standing_unread).
    - The item ended, or it is for other agents now: a message that it is new is closed. One that it changed goes to a
      session that follows an older form of it, so the end comes in its place.
    - The item is gone with its keeper: the message is closed.
    A row with no mark `standing` is no news of an item, whatever its words: a release before the mark wrote it."""
    out, marks = [], [event_extra(r) for r in rows]
    says = [m.get("standing") is not None and (r["text"] or "").startswith(STANDING_STEERS)
            for r, m in zip(rows, marks)]
    ends = {m.get("standing"): n for n, m in enumerate(marks) if not says[n]}
    for n, r in enumerate(rows):
        item = marks[n].get("standing")
        if not says[n] or ends.get(item, -1) > n:
            out.append(r)
            continue
        changed, s = r["text"].startswith(STANDING_STEERS[1]), read_row("SELECT * FROM standing WHERE id=?", (item,))
        steers = s is not None and standing_steers(s, steer_reader(lambda: task_person(r["task"])))
        names = standing_names(s) if s is not None else []
        if steers and s["ended"] is None and agent in standing_reach(s):
            out.append(r)
        elif s is not None and s["ended"] is None and (names is None or agent in names):
            if not marks[n].get("quiet"):
                q("UPDATE events SET extra=json_set(extra, '$.quiet', json('true'), '$.news', ?) WHERE id=?",
                  ("changed" if changed else "new", r["id"]))
        elif steers and changed:
            said = standing_end_say(s, s["ended_why"], ended=s["ended"] is not None)
            q("UPDATE events SET text=?, extra=json_replace(extra, '$.news', 'ended') WHERE id=?", (said, r["id"]))
            out.append(dict(r, text=said))
        else:
            q("UPDATE events SET read_at=0 WHERE id=?", (r["id"],))         # at no time, as standing_news_row does
    return out


def standing_unread(t):
    """The ids of the standing items whose news the session of open task row `t` has not read, for the one refusal of a
    delivery that names them (deliver_result). News from before the session's start is in that start, as the item read
    then. A KPI holds nothing back (R1 of the KPIs, below), nor does what the hub tells a keeper of its item for others
    (standing_left_rows)."""
    rows = q("SELECT * FROM events WHERE agent=? AND task=? AND kind='say' AND read_at IS NULL AND "
             "json_extract(NULLIF(extra,''), '$.standing') IS NOT NULL AND "
             "json_extract(NULLIF(extra,''), '$.standing_left') IS NULL AND "
             "id>(SELECT COALESCE(MAX(id), 0) FROM events WHERE task=? AND kind='task') AND NOT EXISTS (SELECT 1 FROM "
             "standing s WHERE s.id=json_extract(events.extra, '$.standing') AND s.kind='kpi') ORDER BY id",
             (t["owner"], t["id"], t["id"]))
    return sorted({json.loads(r["extra"])["standing"] for r in standing_true_rows(t["owner"], rows)})


# the rule is the fleet manager's, 24 December 2026: "false for a hold or a safety limit, true for a plain rule"
CAN_WAIT_ASKED = ("Say can_wait for a team item, when you keep it and when you end it: false for a hold or a safety "
                  "limit, which each session must hear at once, also in the middle of a step; true for a plain rule, "
                  "which each can hear with its next read or fleet call, so that it wakes nobody. Nothing changed: "
                  "call {tool} again with {same}can_wait")
# ... for an item of the agent's own in a task session, where the hub cannot see that somebody else asked for it
CAN_WAIT_ASKED_OWN = ("Say can_wait for an item of your own, when you keep, change or end it: false for a hold, a "
                      "safety limit or what someone else asked, which your other sessions must hear at once, also in "
                      "the middle of a step; true for a plain rule, which each can hear with its next read or fleet "
                      "call, so that it wakes nobody. Nothing changed: call {tool} again with can_wait")
# a session that began before the hub had the field holds the form without it, for its whole life
CAN_WAIT_ROUTE = (", or, if your form of {tool} does not show it, call_capability(name=\"{tool}\", arguments={{...}}) "
                  "with it")


def can_wait_said(a):
    """can_wait of the call `a`: True, False, or None where it does not say. A ToolError for anything else."""
    given = a.get("can_wait")
    if isinstance(given, str):          # some runtimes send a yes or no as text
        given = {"true": True, "false": False, "": None}.get(given.strip().lower(), given)
    if given is not None and not isinstance(given, bool):
        raise ToolError("can_wait is true or false.")
    return given


def standing_news_now(agent, a, r):
    """The call `a` gives what item `r` says already, or ends it a second time, so it changes nothing. But a session of
    an open task that has not read the news of the item can need it now. Then that news waits no more: it loses the
    marks `quiet` and `news`, so it is typed at once and stays, as news that never could wait (standing_news_row). Only
    what its session would read now is told (standing_true_rows): a line that is typed for an agent that is out of the
    team opens a turn for nothing. The call decides:
    - can_wait is false: the writer corrects a true that was a mistake, as for a hold.
    - It does not say. About an item for one agent the news is told at once, as at a first call (standing_can_wait).
      But a first call about the agent's own item for itself alone in a task session must say it (standing_alone), so a
      repeat there that does not, and that names no message, is no word about waiting: the news waits on. A message
      that a first call may name tells it, because somebody asks now for what the agent did before as its own idea.
      About a team item the news waits on wherever the call comes from, also when it names the owner's message, as an
      agent's first call about one must say it: such a repeat typed a line for each session that rested, once for the
      whole fleet (the reviews of 25 December 2026). So does the news of what a team's target says, though its first
      call need not say it (target_update): a report that gives the number again is such a repeat. It is told at once
      only in the owner's chat, and when a person's message gives the item or its agents.
    - can_wait is true, and a person's message gives the item (source) or its agents: what a person gives never waits.
      Words that a target says already, with the id of the target, change nothing and so give nothing (target_update).
    `r` is the row of the item. For words that the call gives again it is what a first call would keep, with the id of
    the item that says them (standing_keep): an agent that says the owner's words again and names no message says them
    as its own.
    Returns how the answer says so, or "" when no news waited. A session that has read the item hears nothing twice."""
    source, waits, who = a.get("source"), can_wait_said(a), None
    if source or a.get("asked_by"):
        with contextlib.suppress(ToolError):
            who = standing_source(agent, source or a["asked_by"])[0]
    given = who == "person" and (source or a.get("agents"))
    asked = given or chat_context(agent) or r["scope"] == "agent" and (who or not standing_alone(agent, r, {}))
    if waits and not given or waits is None and not asked:
        return ""
    with transaction():
        told = [(e["id"],) for e in DB.execute(
            "SELECT * FROM events WHERE kind='say' AND read_at IS NULL AND json_extract(NULLIF(extra,''), "
            "'$.standing')=? AND json_extract(NULLIF(extra,''), '$.news') IS NOT NULL AND task IN "
            f"(SELECT id FROM tasks WHERE {OPEN_TASK})", (r["id"],)).fetchall() if standing_true_rows(e["agent"], [e])]
        DB.executemany("UPDATE events SET extra=json_remove(extra, '$.quiet', '$.news') WHERE id=?", told)
        if told:
            log_row(agent, f"ended the wait of the news of {iref(r['id'])}: {len(told)} told at once")
    return "Its news waits no more: each running session that has not read it is told at once." if told else ""


def standing_place(agent):
    """Where the call of `agent` comes from: "task" for a session of one of its tasks, "chat" for the owner's chat and
    for a person's window, whose tools work for its conversation task, and None for the fleet manager's own session."""
    kind, task = session_place(agent)
    return "task" if kind == "task" and not is_conversation_task(
        read_row("SELECT source_message FROM tasks WHERE id=?", (task,))) else "chat" if kind else None


def standing_alone(agent, r, a):
    """True when the call `a` about item `r` (a row, or the fields of a new one) is `agent`'s own idea for itself alone
    in a task session (standing_place), as far as the hub can see. `agent` wrote the item, for no message that it names,
    and it steers no other agent; a KPI is never that, because another agent sets it. The call names no message that
    asks for it (asked_by). No other session follows an item of the fleet manager's own."""
    return r["scope"] == "agent" and r["agent"] == r["author"] == agent and a.get("asked_by") in (None, "") and \
        standing_place(agent) == "task"


def standing_can_wait(agent, a, tool, r, own, task, team=None):
    """(whether this news can wait, how the answer says so) by can_wait of the call `a` of `tool` about item `r`, as
    the call leaves it (standing_news_row), or a ToolError. own: an agent wrote the item, in its own words or in the
    owner's. What a person gave (P-<id>), and a KPI, is told at once, whatever the call says. A call that must say it
    and does not changes nothing:
    - One about a team item: a message goes to each session of a team, and the first fleet woke its whole team for each
      rule that no session had to know that hour. team=False: a change of what a team target says, which need not.
    - One about the agent's own item for itself alone in a task session (standing_alone) while the news goes to another
      session (standing_hearers), in the transaction that writes the news, so that no session starts between the two:
      an agent that wrote one rule for itself woke each of its other tasks for it. Told later without a word, a hold
      among them came too late, and the hub cannot see that somebody else asked for such an item: the words of another
      agent go into it, and so do those of the owner's AI session (standing_source). So the refusal and the forms ask
      for false for those.
    Any other call about an item for one agent is told at once without the field, as one in a chat is."""
    given, team = can_wait_said(a), r["scope"] == "team" if team is None else team
    if given is None and own and (team or standing_alone(agent, r, a) and standing_hearers(r, agent, task)):
        # a second call that forgot its agents would keep a new item for the whole team
        same = "" if a.get("agents") in (None, "", []) else "the same agents and "
        raise ToolError(((CAN_WAIT_ASKED if team else CAN_WAIT_ASKED_OWN)
                         + ("" if chat_context(agent) else CAN_WAIT_ROUTE)).format(tool=tool, same=same) + ".")
    if not given:
        return False, ""
    return own, " with its next read or fleet call" if own else " at once: what a person gave, and a KPI, never waits"


def standing_new_rows(agent, fields, by_task, t0, can_wait=False):
    """Inside a transaction: one new item of `agent`, its line in the owner's chat with the fleet manager when a person
    gave it (standing_said) and a message to each running session that it steers (can_wait: standing_news_row). Returns
    its id."""
    in_transaction("standing_new_rows")
    cols = dict(fields, id=unused_id("standing"), agent=agent, created=t0)
    item = DB.execute(f"INSERT INTO standing({','.join(chr(34) + c + chr(34) for c in cols)}) "
                      f"VALUES({','.join('?' * len(cols))})", tuple(cols.values())).lastrowid
    r = DB.execute("SELECT * FROM standing WHERE id=?", (item,)).fetchone()
    said = standing_said(r)
    if said:
        DB.execute("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) VALUES(?,?,?,?,NULL)",
                   (said, f"standing {iref(item)} of {agent}", t0, manager_name()))
    standing_news_rows(r, "new", agent, by_task, t0, can_wait=can_wait)
    names = standing_names(r)
    whom = "itself" if r["scope"] != "team" else "its team" if names is None else ", ".join(names)
    log_row(agent, f"kept {iref(item)}, a {r['kind']} for {whom}, from "
                   f"{r['author']}" + (f" ({item_source(r)})" if item_source(r) else ""))
    return item


def standing_end_rows(r, actor, asked_by, why, t0, by_task=None, ref=None, can_wait=False):
    """Inside a transaction: item `r` ends. actor is the agent that ended it, or 'owner' for the owner's own end and for
    a person he blocked or removed; asked_by, who asked: 'owner', 'P-<id>' or an agent (AUTONOMY.md P3: the hub records
    who asked). ref: the message that the end named (M-<n> or CM-<n>), which the log keeps: the hub cannot read whether
    that message asks for this end, and a later look must find it. Its line to the owner, for an item that a person gave
    (standing_said), and a message to each running session that it steered (can_wait: standing_news_row) go with it."""
    in_transaction("standing_end_rows")
    DB.execute("UPDATE standing SET ended=?, ended_by=?, ended_why=? WHERE id=? AND ended IS NULL",
               (t0, asked_by, why, r["id"]))
    said = standing_said(r, actor, asked_by, why)
    if said:
        DB.execute("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) VALUES(?,?,?,?,NULL)",
                   (said, f"standing {iref(r['id'])} of {r['agent']}", t0, manager_name()))
    standing_news_rows(r, "ended", actor, by_task, t0, why, can_wait)
    log_row(actor, f"ended {iref(r['id'])}, as {asked_by} asked{f' in {ref}' if ref else ''}: {why or '-'}")


# The pass over what was stored before the check of a write (B-790). ITEM_KEYS_LEFT, kv: how many texts it could not
# check, so "0" says that it is done
ITEM_KEYS_LEFT = "item_keys_left"
ITEM_KEYS_FIELDS = ("words", "measure", "how", "name", "unit", "metric", "agent_part")
ITEM_KEYS_NAMED = 20            # items that the manager's message names


def stored_item_texts():
    """Each text of the standing items and the KPI changes, ended ones too: (the agent that wrote it, what the manager's
    message calls it, its table, its row, its fields). A person's or the owner's words were written by the agent that
    keeps the item."""
    team = agents()
    for r in read_rows("SELECT * FROM standing ORDER BY id"):
        yield (r["author"] if r["author"] in team else r["agent"], iref(r["id"]), "standing", r["id"],
               {f: r[f] for f in ITEM_KEYS_FIELDS if r[f]})
        if r["ended_why"]:
            yield (r["ended_by"] if r["ended_by"] in team else r["agent"], f"the end of {iref(r['id'])}", "standing",
                   r["id"], {"ended_why": r["ended_why"]})
    for c in read_rows("SELECT c.id, c.item, c.by, c.words, s.agent FROM kpi_changes c LEFT JOIN standing s ON "
                       "s.id=c.item ORDER BY c.id"):
        yield (c["by"] if c["by"] in team else c["agent"] or manager_name(), f"a change of {iref(c['item'])}",
               "kpi_changes", c["id"], {"words": c["words"]})


def settle_item_keys():
    """At the start, once (kv ITEM_KEYS_LEFT), before the hub answers: a key that nobody registered leaves the standing
    items and the KPI changes that were stored before the write checked them, as the write treats one now:
    [REDACTED:<kind>] in its place, also in the history, a log line, and the owner's card to replace it
    (pattern_alert). The manager reads which item held how many of which kind, and no value. Copies in the records of
    the calls and in messages of that time stay, so the manager's message says that only a new key ends the matter.

    The card comes first: after a stop between the two, the next start finds the key again, and an equal open card
    stands for both. A text that the scan could not check stays as it is, the manager hears of it once, and each start
    tries again. An error stops no start."""
    try:
        before = kv_get(ITEM_KEYS_LEFT)
        if before == "0":
            return
        held, clean, unasked, left, read = [], [], 0, 0, 0
        for who, what, table, row, texts in stored_item_texts():
            counts, read = collections.Counter(), read + 1
            try:
                kept = {f: pattern_counted(text, counts, line=True) for f, text in texts.items()}
            except Exception:   # noqa: BLE001: whatever it is, its words can quote the text
                left += 1
                continue
            if counts:
                kinds = {k: counts[k] for k in PATTERN_KINDS if k in counts}
                asked = pattern_alert(who, what, kinds)
                unasked += not asked
                held.append(f"{what} ({who}): " + ", ".join(f"{k} {n}" for k, n in kinds.items()) +
                            ("" if asked else ", and the hub could not ask the owner to replace it"))
                clean.append((table, row, kept))
        say = []
        if held:
            say.append(f"Older standing items held a key that the vault does not know, by its kind and how many: "
                       f"{'; '.join(held[:ITEM_KEYS_NAMED])}"
                       f"{f'; and {len(held) - ITEM_KEYS_NAMED} more' if len(held) > ITEM_KEYS_NAMED else ''}. The hub "
                       f"keeps [REDACTED:<kind>] in its place now, and a card asks the owner to replace each one"
                       f"{f', but for {unasked} of these places' if unasked else ''}. Older messages and records of "
                       f"calls can still hold it, so only its replacement ends this.")
        if left and str(left) != before:
            say.append(f"The hub could not check {left} text(s) of older standing items for keys. They stay as they "
                       f"are, and each start of the hub tries again.")
        with transaction():
            for table, row, kept in clean:
                DB.execute(f"UPDATE {table} SET {', '.join(f + '=?' for f in kept)} WHERE id=?", (*kept.values(), row))
                for src in ("standing", "ended") if table == "standing" else ():
                    history_rewrite(src, row, iref(row))
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (ITEM_KEYS_LEFT, str(left)))
            if say:
                DB.execute(EVENT, (manager_name(), "say", None, "[hub] " + " ".join(say), now(), "{}"))
            if read:
                log_row("hub", f"looked for keys in {read} texts of older standing items: {len(held)} held one, {left} "
                               f"not checked")
    except Exception as e:      # a start step never stops the start (main): the next start tries again
        print_fault()
        with contextlib.suppress(Exception):
            log("hub", f"the older standing items were not checked for keys at this start, and the next start tries "
                       f"again: {type(e).__name__}")


def standing_person_rows(pid, why, t0, kept_agents=None):
    """Inside the transaction that blocks or removes a person, or takes agents off their list: the items they gave end,
    on the owner's word (AUTONOMY.md P3: blocking or removing a person ends their items). With kept_agents, only the
    items of the agents they lost."""
    in_transaction("standing_person_rows")
    for r in DB.execute("SELECT * FROM standing WHERE ended IS NULL AND author_kind='person' AND author=? ORDER BY id",
                        (f"P-{pid}",)).fetchall():
        if kept_agents is None or r["agent"] not in kept_agents:
            standing_end_rows(r, "owner", "owner", why, t0)


def standing_left_reads(r, task_id):
    """True when the session of task T-<task_id> reads that item `r`, which its agent kept for others, ended with the
    last of them (standing_left_rows): a session that news of an item goes to (standing_news_rows) and that sees the
    items its agent keeps for others (standing_away). Inside a transaction."""
    t = DB.execute("SELECT id, owner, scope_person, source_conversation, source_message FROM tasks WHERE id=?",
                   (task_id,)).fetchone()
    reader = steer_reader(lambda: task_person(task_id))
    return t["source_message"] is None and answer_question_of(task_id) is None and task_scope(t) is None and \
        not browser_step(task_id) and standing_steers(r, reader) and \
        (r["author_kind"] == "person" or not standing_apart(reader))


def standing_left_rows(agent, t0):
    """Inside the transaction that removes `agent` (remove_rows): each active team item that names it (only_for) names
    it no more, so that no later agent of its name gets a rule that was for this one. An item that named nobody else
    ends: it steers nobody, and without its names it would be a rule for the whole team. Its keeper, which it does not
    steer, hears of that end once, because the rule can be for the agent that does the work now: in its newest session
    that works, before one that waits for an answer or for a time, or is on hold; or, with none that began, in the
    next one of a lead (waiting_say_rows), and a task that ends with this unread gives it back for the next one
    (unfile_notices)."""
    in_transaction("standing_left_rows")
    for r in DB.execute("SELECT * FROM standing WHERE ended IS NULL AND only_for IS NOT NULL AND agent!=? ORDER BY id",
                        (agent,)).fetchall():
        names = standing_names(r)
        if agent not in names:
            continue
        left = [n for n in names if n != agent]
        if left:
            DB.execute("UPDATE standing SET only_for=? WHERE id=?", (json.dumps(left), r["id"]))
            log_row("owner", f"{iref(r['id'])} is for {', '.join(left)} now: {agent} was deleted")
        else:
            why = f"it was for {shown_role(agent)} alone, which was deleted"
            standing_end_rows(r, "owner", "owner", why, t0)
            if role_of(r["agent"]) == "manager":
                standing_news_rows(r, "ended", "owner", None, t0, why, names=[r["agent"]])
                continue
            tasks = DB.execute("SELECT id, state FROM tasks WHERE owner=? AND state IN ('working', 'input-required', "
                               "'auth-required') ORDER BY id DESC", (r["agent"],)).fetchall()
            reads = [t for t in tasks if standing_left_reads(r, t["id"])]
            works = [t for t in reads if t["state"] == "working" and not parked(t["id"]) and not active_hold(t["id"])]
            tid = next((t["id"] for t in works + reads), None)
            DB.execute(EVENT, (r["agent"], "say", tid, standing_end_say(r, why), t0,
                               json.dumps({"standing": r["id"], "standing_left": True, **QUIET_SAY})))


def standing_digest(r):
    """What a reader follows of item `r`, in short: a change of it is news, a new progress is not."""
    return hashlib.sha256(json.dumps([r[k] for k in TARGET_FIELDS]).encode()).hexdigest()[:16]


def standing_told(cid):
    """{item id: standing_digest} of the items that conversation window C-<cid> was told of, or None before its
    count started."""
    try:
        told = json.loads(kv_get(f"standing_told:{cid}") or "null")
    except ValueError:
        return None
    return told if isinstance(told, dict) else None


def standing_pull(agent, cid, opening=None):
    """L3's part of read_messages in a conversation window with the agent's tools (lane L2's conversation_read): what
    changed in the items that steer `agent` since this window last read, one message each, as a task session gets
    them (standing_news_rows). The window acts only on what it reads, so its next read is in time, and the news needs
    no signal and no turn of its own. opening: True when this read is the window's brief, whose per-task block
    carries the active items; False for a brief with no block, which gets each of them here; None for a later read.
    A window from before this count starts it with no news."""
    reader = steer_reader(lambda: conversation_person(cid, agent))
    t0, active = now(), {r["id"]: r for r in steering_items(agent, kpis=False, reader=reader)}   # a window reads no KPI
    apart = standing_apart(reader)          # b5-privacy.md: a person's window reads no check or progress of a target
    seen = {str(i): standing_digest(r) for i, r in active.items()}
    told = standing_told(cid) if opening is None else seen if opening else {}
    news = []
    if told is not None:
        for i, r in active.items():
            if str(i) not in told:
                news.append(standing_new_say(r, agent, t0, apart))
            elif told[str(i)] != seen[str(i)]:
                news.append(standing_change_say(r, agent, t0, apart))
        gone = [int(i) for i in told if str(i).isdigit() and int(i) not in active]
        for r in read_rows(f"SELECT * FROM standing WHERE id IN ({','.join('?' * len(gone))}) ORDER BY id",
                           tuple(gone)) if gone else []:
            news.append(standing_end_say(r, r["ended_why"], r["ended"] is not None))
    if seen != standing_told(cid):
        kv_set(f"standing_told:{cid}", json.dumps(seen))
    return news


def standing_seen_here(agent, task, item):
    """After a tool call changed item `item`: when the call came from a conversation window with the agent's tools,
    whose tools work for its open conversation task `task`, that window knows the change already, so its next read
    does not tell it, as a task session that makes a change is not told of it either."""
    t = read_row("SELECT * FROM tasks WHERE id=?", (task,)) if task else None
    told = standing_told(t["source_conversation"]) if is_conversation_task(t) else None
    if told is None:
        return                  # not a conversation window's call, or its next read starts the count
    r = next((x for x in steering_items(agent, kpis=False, reader=steer_reader(
        lambda: conversation_person(t["source_conversation"]))) if x["id"] == item), None)
    if r:
        told[str(item)] = standing_digest(r)
    else:
        told.pop(str(item), None)
    kv_set(f"standing_told:{t['source_conversation']}", json.dumps(told))


def record_progress(target, value, source):
    """Inside the caller's transaction: the newest progress of a target. L4 calls it in a check run's decision when the
    check prints `progress <number>` as its first line (AUTONOMY.md 6.5), and set_target when an agent reports the
    progress of a target that names no check. source is the number of the wake-up rule whose check measured it, or the
    name of the agent that reported it; target is an item id, or None for every active target that names that check.
    A target that names a check takes its progress only from that check. Returns None when it recorded, else why not,
    in words: it raises nothing for a refused value, so a refused line never costs a check its run, and it wakes
    nobody (a check wakes its agent with its own lines)."""
    in_transaction("record_progress")
    if isinstance(value, bool):
        return "progress is a number."
    try:
        value = float(value)
    except (TypeError, ValueError):
        return "progress is a number."
    if not math.isfinite(value):
        return "progress is a finite number."
    check = source if isinstance(source, int) and not isinstance(source, bool) else None
    if target is None:
        if check is None:
            return "Without a target, progress comes from a check."
        rows = read_rows("SELECT * FROM standing WHERE kind='target' AND ended IS NULL AND \"check\"=? ORDER BY id",
                         (check,))
        if not rows:
            return f"No active target names the check of wake-up rule {check}."
    else:
        rows = read_rows("SELECT * FROM standing WHERE id=? AND kind='target'", (target,))
        if not rows:
            return f"There is no target {iref(target)}."
    for r in rows:
        if r["ended"]:
            return f"{iref(r['id'])} has ended."
        if r["check"] and r["check"] != check:
            return (f"{iref(r['id'])} takes its progress only from the check of wake-up rule {r['check']}, which "
                    f"records it at each run.")
        if check is not None and r["check"] != check:
            return f"{iref(r['id'])} does not name the check of wake-up rule {check}."
    for r in rows:
        DB.execute("UPDATE standing SET progress=? WHERE id=?", (value, r["id"]))
    return None


def item_words(value, what="words"):
    words = " ".join(str(value or "").split())
    if not words or len(words) > STANDING_WORDS_MAX:
        raise ToolError(f"{what} is 1 to {STANDING_WORDS_MAX} characters: the wish in one sentence.")
    return words


def item_field(value, what):
    text = " ".join(str(value or "").split())
    if not text or len(text) > STANDING_FIELD_MAX:
        raise ToolError(f"{what} is 1 to {STANDING_FIELD_MAX} characters.")
    return text


def item_value(value, what):
    if isinstance(value, bool):
        raise ToolError(f"{what} is a number, for example 90.")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ToolError(f"{what} is a number, for example 90.") from None
    if not math.isfinite(number):
        raise ToolError(f"{what} is a finite number.")
    return number


def item_scope(agent, value):
    scope = str(value or "").strip().lower()
    if scope not in STANDING_SCOPES:
        raise ToolError("scope is agent (it steers you) or team (it steers you and every agent of your team).")
    if scope == "team" and not team_below(agent):
        raise ToolError("Nobody is in your team, so an item for it would steer only you: scope agent.")
    return scope


# agents=["whole team"]: the word for an item that is for its keeper and the keeper's whole team. No agent has this name
# (a name holds no space), and for the two tools it is never an agent of this role (call_tool)
WHOLE_TEAM = "whole team"


def item_agents(agent, scope, value):
    """The field agents of an item of `agent`, as standing.only_for keeps it: a JSON list of names in the team's order,
    or None for an item that names none, or gives the word WHOLE_TEAM alone. A team item can name some agents of the
    keeper's team, and the keeper too: only their sessions start with it and hear of it (standing_reach), so an agent
    outside the team is refused. One that is for the keeper alone has scope agent."""
    if value in (None, "", []):
        return None
    if scope != "team":
        raise ToolError("agents goes with scope team: the agents of your team that this item is for. An item of scope "
                        "agent steers you alone.")
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ToolError("agents is a list of agents' names.")
    if WHOLE_TEAM in [agent_words(v) for v in value]:
        if len(value) > 1:
            raise ToolError(f'agents=["{WHOLE_TEAM}"] goes with no other name, so nothing was kept.')
        return None
    line = [agent] + team_below(agent)
    out = [v for v in dict.fromkeys(value) if v not in line]
    if out:
        raise ToolError(f"{', '.join(out)} {'is' if len(out) == 1 else 'are'} not in your team, so nothing was kept. "
                        f"agents names agents of your team ({', '.join(line[1:])}), and {agent}, you, when it is "
                        f"for you too.")
    if set(value) == {agent}:
        raise ToolError("An item for you alone has scope agent, and no agents.")
    return json.dumps([n for n in line if n in value])


def target_check(agent, value):
    """The wake-up rule whose check measures a target: one of the agent's own, or None. Only a check that prints lines
    records progress (AUTONOMY.md 6.5: its first line "progress <number>"), so a target takes no other check, and
    while the fleet takes no such checks (checks.lines) the agent reports a target's progress itself."""
    if value in (None, ""):
        return None
    try:
        rule = wakeups.trigger_ref(value)
    except wakeups.Refused:
        raise ToolError("check is the number of one of your own wake-up rules with a code check, for example 7.") \
            from None
    row = read_row("SELECT agent, state, check_spec FROM triggers WHERE id=?", (rule,))
    if not row or row["agent"] != agent or row["state"] == "deleted" or not row["check_spec"]:
        raise ToolError(f"Wake-up rule {rule} is not one of your own with a code check (see_triggers).")
    if wakeups.is_read(json.loads(row["check_spec"])):
        raise ToolError(f"Wake-up rule {rule} has a read that the hub makes: its lines are ids, and it prints no "
                        f"progress. A target's check is your own code that prints \"progress <number>\" first.")
    if not wakeups.is_lines(json.loads(row["check_spec"])):
        raise ToolError(f"Wake-up rule {rule}'s check does not print lines, so it records no progress: a target's "
                        f"check prints \"progress <number>\" as its first line." +
                        ("" if setting("checks.lines") else " This fleet does not take such checks yet: leave check "
                         "out, and give the target's progress yourself with progress."))
    return rule


# ---------------------------------------------------------------- KPIs (lanes/agent-kpis.md)
#
# The owner, 20 November 2026: KPIs for each agent but the fleet manager, which the parent agent sets and changes, from
# data that the agents' work makes visible. The design: ~/dev/founderizer-plans/agent-kpis-spec.md, version 10. A KPI
# is a standing item of the kind kpi. Its parent, the agent that gives the measured agent its tasks (task_giver), sets,
# changes, links and ends it (R3). A line check that the parent linked measures it, never the agent's own words (R2).
# It measures and never limits (R1): nothing waits, stops or is refused because of a KPI. Behind the setting kpis
# until its live check has passed.

KPI_DIRECTIONS = {"at_least": "≥", "at_most": "≤"}
KPI_METRIC = re.compile(r"[a-z0-9_]{1,40}")
KPI_NAME_MAX, KPI_UNIT_MAX, KPI_WINDOW_MIN = 40, 8, 7
KPI_CODE = re.compile(r"\b[A-Za-z]{1,3}-[0-9]+\b")          # a code such as I-12 or T-61, which a name never holds
KPI_DAY = 86400
KPIS_OFF = "KPIs are not on in this fleet yet (the setting kpis), so nothing changed."
# R2 as version 2 has it (plan 4.3), for the setup task (spec 7.1); set_kpi's description says it in short
KPI_DATA_RULE = ("A value comes from the check, which reads records that others write in a business system (staff's "
                 "sent text, CI results, a customer's reply), never a hub record such as a task or a case: a check "
                 "cannot read those. The typed reports to your duties reach a check only through its input `reports` "
                 "(their ids and times), and their covers and case closes are the measured agent's own acts, which may "
                 "select records but never give an end time. A field that the measured agent writes may select which "
                 "records count, never the outcome. A record that the measured agent wrote counts only as the "
                 "source's own history shows it at the time of the outcome (the draft as it was when staff sent it); "
                 "when the source keeps no such history, that record cannot decide the outcome. No tool takes a value "
                 "in words.")


def kpi_parent(agent):
    """The agent that sets, changes, links and ends `agent`'s KPIs: the one that gives it its tasks (task_giver), the
    one changer of its model too (spec R3). None for the fleet manager, which has no KPIs (R4)."""
    return None if role_of(agent) == "manager" else task_giver(agent)


def kpi_setters(target):
    """The agents that set `target`'s KPIs, nearest first (KPIs version 2, 4.4): its parent (task_giver), the agent
    that gives the parent its tasks, and so on up to the fleet manager. A lead that cannot act is not in it, as
    task_giver skips it. [] for the fleet manager, which has no KPIs. team.json only."""
    out, at = [], target
    if role_of(target) == "manager":
        return out
    while True:
        up = task_giver(at)
        if not up or up == target or up in out:
            return out
        out.append(up)
        at = up


def kpi_rank(actor, target):
    """`actor`'s rank over `target`'s KPIs (4.4): 1 for the parent, 2 for the agent above it, and so on; None when it
    is no agent of kpi_setters."""
    setters = kpi_setters(target)
    return setters.index(actor) + 1 if actor in setters else None


def kpi_may_set(actor, target):
    """None, or a ToolError's words: may `actor` set, change, link or end `target`'s KPIs? Its parent may, and each
    agent above the parent (KPIs version 2, 4.4: a lead for its whole subtree, the fleet manager for every agent),
    inside the locks of kpi_locked. The measured agent proposes."""
    if target not in agents():
        return f"There is no agent {target} in the team."
    if role_of(target) == "manager":
        return f"{target} is the fleet manager, which has no KPIs."
    if kpi_rank(actor, target) is not None:
        return None
    parent = kpi_parent(target)
    if actor == target:
        return f"{name_and_role(parent)} sets your KPIs: propose a change with message_agent."
    return f"{name_and_role(parent)} sets {target}'s KPIs, as it gives {target} its tasks, and so does each agent " \
           f"above it: ask it with message_agent."


# KPIs version 2 (4.4): a KPI's fields, as its changes name them for the locks; "check" is its link (a check or a hub
# measure, with how and the agent's part)
KPI_LOCK_FIELDS = ("name", "words", "direction", "number", "unit", "window_days", "metric", "measured_by", "check")


def kpi_changes_named(r):
    """(fields, by, rank, asked_by, at) of each change of KPI row r that named its fields (4.4), newest first: who
    made it, that changer's rank over the agent now (kpi_rank: None when it is no longer above it, so it locks
    nothing), the owner's message that asked for it or None, and when. A change of before version 2 names none. A
    read."""
    return [(json.loads(c["fields"]), c["by"], kpi_rank(c["by"], r["agent"]), c["asked_by"], c["at"]) for c in
            read_rows("SELECT by, fields, asked_by, at FROM kpi_changes WHERE item=? AND fields IS NOT NULL ORDER BY "
                      "id DESC", (r["id"],))]


def kpi_step_open(r, actor):
    """The time of the hub's step "Name who measures" of KPI row r (kpi_name_who_rows) while it waits for `actor`, the
    KPI's parent: the owner of its open task, or, for an inbox message of the fleet manager's (no task), the parent
    until a new link, a new setup or a new value (kpi_step_over_rows). None otherwise. A read."""
    row = read_row("SELECT v FROM kv WHERE k=?", (f"kpi_name_who:{r['id']}",))
    if not row or actor != kpi_parent(r["agent"]):
        return None
    step = json.loads(row["v"])
    if step["task"] is None and role_of(actor) != "manager":   # an inbox step went to the fleet manager alone
        return None
    if step["task"] is not None and not read_row(f"SELECT 1 FROM tasks WHERE id=? AND owner=? AND {OPEN_TASK}",
                                                 (step["task"], actor)):
        return None
    return step["at"]


def kpi_locks(r, actor):
    """[(field, by, rank, asked_by, at)] that a change by `actor` of KPI row r must pass (4.4): for each field, the
    newest change that named it. The hub's step "Name who measures" asks the parent to restore the measurement, so
    while it waits for that parent (kpi_step_open) no change of the measurer or the link from before the step locks
    them for it, the owner's choice included: he asked for a measurement, and the step is how it comes back. A change
    after the step is a choice made since, and locks as ever. A read."""
    step = kpi_step_open(r, actor)
    locks = {}
    for fields, by, rank, asked, at in kpi_changes_named(r):
        for f in fields:
            if not (step is not None and f in ("measured_by", "check") and at <= step):
                locks.setdefault(f, (f, by, rank, asked, at))
    return list(locks.values())


def kpi_said_at(ref):
    """(event id, time) of the owner's message `ref` (M-<n>): its ui_requests or steers row. A read."""
    n = int(SOURCE_REF.match(str(ref)).group(2))
    row = read_row("SELECT created FROM ui_requests WHERE event_id=?", (n,)) or \
        read_row("SELECT created FROM steers WHERE event_id=?", (n,))
    return n, row["created"] if row else None


def kpi_locked(actor, r, fields, owner, same=True):
    """None, or a ToolError's words: may `actor` change `fields` of KPI row r, or end it (fields None)? owner: the
    owner's own message M-<n> that the call names (kpi_asked), or None (4.4). same: False when the number is locked
    only for what a change of direction or unit does to it.

    A field that his message set changes only on a later message of his (a higher M number: he may send two before
    the first is applied, and his later word passes whoever applied his earlier one), or the number on the same one
    again, to another figure that it holds; one that a higher rank set on its own word changes only from that rank or
    above, while that changer is still above the agent, or on a message of his sent after that change. Two fields lock nothing while the hub asks the parent to set them again: the link (check) while the KPI
    has none, and measured_by while its measurer is no agent of the parent's; and the step "Name who measures" frees
    both for its parent (kpi_locks). An end passes every change that the KPI ever had, with no such exception: the
    highest rank and the owner's latest ask, whatever changed after them."""
    rank = kpi_rank(actor, r["agent"])
    n, said = kpi_said_at(owner) if owner else (None, None)
    if fields is None:
        locks = [(f, by, theirs, asked, at) for names, by, theirs, asked, at in kpi_changes_named(r) for f in names]
    else:
        locks = [lock for lock in kpi_locks(r, actor) if lock[0] in fields and not (
            (lock[0] == "check" and not (r["check"] or r["source"])) or
            (lock[0] == "measured_by" and not kpi_measurer_ok(r)))]
    for f, by, theirs, asked, at in locks:
        if asked:                   # his own ask: his later word passes it, whoever applied it
            again = same and fields is not None and f == "number"
            if owner is None or not (n > int(asked[2:]) or again and n == int(asked[2:])):
                return (f"The owner asked for {iref(r['id'])}'s {f} in {asked}: it changes, and the KPI ends, only on "
                        f"a later message of theirs, named in asked_by, that holds any new number"
                        + (f" (the number also on {asked} again, to another figure in it)." if again else ".")
                        + (f" {owner} is not later than {asked}." if owner else ""))
            continue
        after = owner is not None and said is not None and said > at
        if not after and theirs is not None and rank is not None and theirs > rank:
            return (f"{name_and_role(by)} set {iref(r['id'])}'s {f}, above you: ask it with message_agent."
                    + (f" {owner} was sent before that change." if owner else ""))
    return None


def kpi_owner_said(agent, target, ref):
    """The text of the owner's own message `ref` (M-<n>) that asks for a set, change or end of a KPI of `target` (4.4):
    his own hand (not an AI session's or a program's), sent to `target` or to an agent above it up to the caller
    `agent`, which passed his words up (kpi_rule_sentence, chat_kpi_text); a message to an agent above the caller is
    that agent's to act on, and naming it would carry his lock past the agents above. In an owner chat, a message of
    his to that chat, as standing_chat takes one. A ToolError otherwise."""
    m = SOURCE_REF.match(str(ref or ""))
    if not m or m.group(1).upper() != "M":
        raise ToolError("asked_by names the owner's own message that asks for it: M-<n>, as read_messages gives it.")
    n = int(m.group(2))
    if chat_context(agent) and not read_row("SELECT 1 FROM ui_requests WHERE event_id=? AND recipient=? AND "
                                            "kind='message'", (n, agent)):
        raise ToolError(f"In your owner chat, asked_by names the owner's message to you that asks for it, and M-{n} "
                        f"is none.")
    said = read_row("SELECT text, recipient, hand, connection FROM ui_requests WHERE event_id=? AND kind='message'",
                    (n,)) or \
        read_row("SELECT s.text, t.owner recipient, s.hand, s.connection FROM steers s JOIN tasks t ON t.id=s.task "
                 "WHERE s.event_id=?", (n,))
    above = line_above(target)
    if not said or said["recipient"] not in [target] + above:
        raise ToolError(f"M-{n} is no message of the owner's to {target} or to an agent above it.")
    if said["recipient"] not in [target] + above[:above.index(agent) + 1 if agent in above else 0]:
        raise ToolError(f"M-{n} went to {name_and_role(said['recipient'])}, above you: it acts on that message itself.")
    if not owner_force(said["hand"]) or said["connection"] is not None:
        raise ToolError(f"M-{n} came through an AI session or a program, not from the owner's own hand, so it asks "
                        f"for no KPI.")
    return said["text"] or ""


KPI_FIGURE = re.compile(r"(?:(?<![^\s(\[=<>:\"'\u2264\u2265\u201c\u2018])([-\u2212]))?(?<![A-Za-z0-9_.,])(?<![A-Za-z][-\u2212])([0-9]+(?:[.,][0-9]+)*|[.,][0-9]+)"
                        r"([kK](?![A-Za-z]))?")


def kpi_figure_readings(x):
    """The values that the digits and marks `x` can mean: "4.5" and "4,5" a decimal; "1,000" and "2.500" a thousands
    group in one writing and a decimal in another, so both, but "0.500" only a decimal; "1.000.000" groups of three;
    "1.234,5" and "1,234.5" the last mark the decimal one, after groups of three. [] for a form that no writing has
    ("1,2.5")."""
    seps = [c for c in x if c in ".,"]
    if not seps:
        return [float(x)]
    if x[0] in ".,":
        return [float("0." + x[1:])] if len(seps) == 1 else []
    if len(set(seps)) == 2:
        dec = seps[-1]
        head, tail = x.rsplit(dec, 1)
        group = "," if dec == "." else "."
        ok = x.count(dec) == 1 and all(len(g) == 3 for g in head.split(group)[1:])
        return [float(head.replace(group, "") + "." + tail)] if ok else []
    if len(seps) == 1:
        whole, part = x.split(seps[0])
        return [float(f"{whole}.{part}")] + ([float(whole + part)] if len(part) == 3 and whole[0] != "0" else [])
    return [float(x.replace(seps[0], ""))] if all(len(g) == 3 for g in x.split(seps[0])[1:]) else []


def kpi_figures(text):
    """The numbers that `text` writes, each read every way that a writer may mean it (kpi_figure_readings), so that a
    level that the owner wrote in either way of writing numbers is his (kpi_asked): "80", "80%", "-5" and "=-5", ".5",
    "16.1k" (16,100), "2.500" (2.5 and 2500). A ref such as M-12 or I-116 is no number, a minus after anything but a
    space, a bracket, a sign of comparison or a quote is a dash ("28-30", "20%-30%"), and digits after a letter are
    part of a word ("x5", "v1.2")."""
    out = []
    for m in KPI_FIGURE.finditer(text or ""):
        scale = (-1 if m.group(1) else 1) * (1000 if m.group(3) else 1)
        out += [round(v * scale, 9) if m.group(3) else v * scale for v in kpi_figure_readings(m.group(2))]
    return out


def kpi_asked(agent, target, a):
    """(asked_by, note) of a set_kpi call (4.4): the owner's message M-<n> that it names, checked (kpi_owner_said), or
    None; and the reply's sentence when a new number is not in his message, which makes the call the caller's own, at
    its rank, with no lock of his ("make the fix time one day" for a level of 24 h)."""
    if a.get("asked_by") in (None, ""):
        return None, ""
    text = kpi_owner_said(agent, target, a["asked_by"])
    ref = f"M-{SOURCE_REF.match(str(a['asked_by'])).group(2)}"
    if a.get("number") not in (None, ""):
        number = item_value(a["number"], "number")      # as kpi_fields reads it, also from words such as "70"
        if number not in kpi_figures(text):
            return None, (f" {ref} does not hold the number {item_number(number)}, so this is your own change, at "
                          f"your rank, with no lock of the owner's.")
    return ref, ""


def kpi_route(owner):
    """The wake-up route of a hub task of `owner` (spec 7: each is an ordinary task, routed as a wake-up of it), or a
    ToolError in the route's own words: an agent in setup, or one that no route reaches, gets no KPI step."""
    if not agent_active(owner):
        raise ToolError(f"{owner} is in setup: it gets no work until the owner activates it.")
    route, why = wakeups.wake_route(wake_org(), owner)
    if route is None:
        raise ToolError(why)
    return route


def kpi_giver_words(actor, r):
    """"you give" for the parent of KPI row r, and "<parent> gives" for an agent above it (4.4)."""
    parent = kpi_parent(r["agent"])
    return "you give" if actor == parent else f"{parent} gives"


def kpi_measuring(actor, target, value):
    """The agent that measures `target`'s KPI (spec 5.1): the measured agent by default; else an agent whose tasks the
    parent gives, or the parent itself when it is a lead. Never the fleet manager, which holds no task. The parent is
    the KPI's, also when `actor` is an agent above it (KPIs version 2, 4.4)."""
    parent = kpi_parent(target)
    whose = "you" if actor == parent else parent
    them = "yourself when you are a lead" if actor == parent else f"{parent} itself when it is a lead"
    name = str(value or "").strip() or target
    if name not in agents():
        raise ToolError(f"measured_by: there is no agent {name} in the team.")
    if role_of(name) == "manager":
        raise ToolError(f"measured_by is never the fleet manager, which holds no task: name an agent whose tasks "
                        f"{whose} give{'' if whose == 'you' else 's'}, or {them}.")
    if name != target and not (name == parent and role_of(parent) == "lead") and task_giver(name) != parent:
        raise ToolError(f"measured_by is {target}, an agent whose tasks {whose} give{'' if whose == 'you' else 's'}, "
                        f"or {them}: an agent that already holds the source, as a KPI gives no access.")
    if shell_off(name):
        raise ToolError(f"{name}'s Shell box is off, so it writes no check: name measured_by, an agent whose tasks "
                        f"{whose} give{'' if whose == 'you' else 's'} that holds the source, or {them}.")
    return name


def kpi_measurer_ok(r):
    """True while KPI row r's measuring agent is its parent or an agent whose tasks its parent gives (spec 5.1): one
    that moved away measures it no more, and its rules are not the parent's to read."""
    measuring, parent = r["measured_by"], kpi_parent(r["agent"])
    return measuring == parent or (measuring in agents() and task_giver(measuring) == parent)


def kpi_measuring_agent(r):
    """Who measures KPI row r: the agent named when it was set or last given measured_by (spec 5.1), stored, so that a
    move of the team never makes another agent its measurer. The rule that it links must be that agent's own."""
    return r["measured_by"]


def kpi_fields(a, old=None):
    """The parent's fields of a KPI from set_kpi's arguments, checked: all of them for a new KPI (old None), and for a
    change of row `old` those that `a` gives. A ToolError for a wrong one."""
    f = {}

    def given(key):
        return old is None or a.get(key) not in (None, "")
    if given("name"):
        name = " ".join(str(a.get("name") or "").split())
        if not name or len(name) > KPI_NAME_MAX or KPI_CODE.search(name):
            raise ToolError(f"name is the KPI's title in 1 to {KPI_NAME_MAX} characters of plain words, with no code "
                            f"such as I-12.")
        f["name"] = name
    if given("words"):
        f["words"] = item_words(a.get("words"))
    if given("direction"):
        direction = str(a.get("direction") or "").strip()
        if direction not in KPI_DIRECTIONS:
            raise ToolError("direction is at_least (on target at the level or above it) or at_most (at it or below).")
        f["direction"] = direction
    if given("number"):
        f["number"] = item_value(a.get("number"), "number")
    if old is None or a.get("unit") is not None:
        unit = str(a.get("unit") or "").strip()
        if len(unit) > KPI_UNIT_MAX or any(c.isspace() for c in unit):
            raise ToolError(f"unit is %, h, d, a currency code, or empty for a count: at most {KPI_UNIT_MAX} "
                            f"characters with no space, which the owner's chart shows.")
        f["unit"] = unit
    if old is None or a.get("window_days") not in (None, ""):
        days = a.get("window_days")
        days = KPI_WINDOW_MIN if days in (None, "") else days
        if isinstance(days, bool) or not isinstance(days, (int, float)) or not math.isfinite(days) or \
                int(days) != days or not KPI_WINDOW_MIN <= days <= 3650:
            raise ToolError(f"window_days is the days that one value covers: a whole number from {KPI_WINDOW_MIN}, so "
                            f"that each week of the owner's chart shows its days' work.")
        f["window_days"] = int(days)
    if given("metric"):
        metric = str(a.get("metric") or "").strip()
        if not KPI_METRIC.fullmatch(metric):
            raise ToolError("metric is the name that the check prints in its line \"kpi <metric> <value>\": 1 to 40 "
                            "characters of a-z, 0-9 and _.")
        f["metric"] = metric
    return f


def kpi_item(item):
    """The active KPI row I-<item>, or a ToolError."""
    r = read_row("SELECT * FROM standing WHERE id=?", (item,))
    if not r or r["kind"] != "kpi":
        raise ToolError(f"{iref(item)} is no KPI (see_standing).")
    if r["ended"]:
        raise ToolError(f"{iref(item)} ended {ago(r['ended'])} ago: set a new KPI with set_kpi.")
    return r


def kpi_value_text(r, value):
    """A value of KPI row r with its unit: "80%", "5 h", "12"."""
    unit = r["unit"] or ""
    return item_number(value) + ("" if not unit else unit if unit == "%" else f" {unit}")


def kpi_level(r):
    """A KPI's level in words: "at least 80%", "at most 5 h"."""
    return f"{'at least' if r['direction'] == 'at_least' else 'at most'} {kpi_value_text(r, r['number'])}"


def kpi_change_row(item, by, words, t0, reads=None, fields=None, asked_by=None, opened=None):
    """Inside a transaction: one line of a KPI's own history (spec 7.5): who changed it, when, what, and after how many
    outside texts that session had read (save_provenance); with KPIs version 2 (4.4) the fields that it named, for
    the locks (kpi_locks), and the owner's message that asked for it. When an agent above the KPI's parent made it,
    the parent reads who and what in its next task session (waiting_say_rows); opened: the setup task that this same
    change opened, whose details say all of it."""
    in_transaction("kpi_change_row")
    DB.execute("INSERT INTO kpi_changes(item,at,by,words,outside_reads,fields,asked_by) VALUES(?,?,?,?,?,?,?)",
               (item, t0, by, words[:500], reads, json.dumps(list(fields)) if fields is not None else None, asked_by))
    r = DB.execute("SELECT agent, name, setup_task FROM standing WHERE id=?", (item,)).fetchone()
    parent = kpi_parent(r["agent"]) if r and r["agent"] in agents() else None
    if parent and by != parent and role_of(parent) != "manager" and (kpi_rank(by, r["agent"]) or 0) > 1:
        # under the parent's own open setup task of this KPI when it measures it itself: that session reads it now
        setup = DB.execute(f"SELECT id FROM tasks WHERE id=? AND owner=? AND {OPEN_TASK}",
                           (r["setup_task"], parent)).fetchone() if r["setup_task"] else None
        if setup and setup["id"] == opened:
            return
        DB.execute(EVENT, (parent, "say", setup["id"] if setup else None, mask_secrets(
            f"[hub] {name_and_role(by)}, above you, made a change to the KPI {iref(item)} of {r['agent']} "
            f"({r['name']})" + (f", as the owner asked in {asked_by}" if asked_by else "") + f": {words[:500]}"),
            t0, json.dumps({"kpi_note": item})))


def kpi_step_rows(owner, task, t0, job=None):
    """Inside a transaction: one step of the hub's for `owner`, routed as a wake-up of it (spec 7): a task, a subtask
    of its lead's team-results task where a lead gives it its tasks, or one inbox message for the fleet manager.
    Returns {"task": id} or {"event": id}, or {} when no route reaches `owner` now; the next value tries again."""
    in_transaction("kpi_step_rows")
    route = wakeups.wake_route(wake_org(), owner)[0] if owner in agents() and agent_active(owner) else None
    if route is None:
        return {}
    if route["kind"] == "message":
        say = f"[hub] {task['title']}. {task['details']}\nDone when: {task['done_when']}"
        return {"event": DB.execute(EVENT, (route["to"], "say", None, mask_secrets(say), t0, "{}")).lastrowid}
    common = {"needs": "none", "goal": None, "goal_id": None, "follows": None, "case_id": None, "parent": None}
    if route["parent"]:             # plan P9.11: the lead's one task for its team's results
        common["parent"] = lead_batch_rows(route["requester"], t0)
    return {"task": admit_task(route["requester"], dict(common, owner=owner, job=job, **task))}


def kpi_setup_fields(r, measuring, by=None):
    """The setup task of KPI row r for its measuring agent (spec 7.1); by: the agent whose change opened it, when it
    is not the KPI's author."""
    parent, measured, setter = shown_role(kpi_parent(r["agent"])), shown_role(r["agent"]), shown_role(by or r["author"])
    return {"title": f"Measure {r['name']}",      # its setter may be above the parent (KPIs version 2, 4.4)
            "details": (f"{setter} {'changed' if by else 'set'} a KPI on {name_and_role(r['agent'])}, {iref(r['id'])}: "
                        f"{full_stop(r['words'])} "
                        f"Its level: {kpi_level(r)}, over {r['window_days']} days. Its metric: {r['metric']}. "
                        + (f"It is {measured}'s department's KPI: the results of its whole team's work. "
                           if role_of(r["agent"]) == "lead" else
                           f"It measures a number that {measured}'s own work on its tasks and duties moves, never one "
                           f"that mostly outside factors or other agents move. ") + "\n\n"
                        f"Write a wake-up rule of your own whose check prints lines, or edit one that you have: its "
                        f"first line is \"progress <number>\" when a target uses it too, and then the line "
                        f"\"kpi {r['metric']} <value>\", the value of the last {r['window_days']} days as one number. "
                        f"After it, each past day may follow as \"kpi {r['metric']} <value> <unix-seconds>\" (the end "
                        f"of that day's window: the midnight after it, in the time zone {goal_settings()[2].key}), up "
                        f"to {KPI_BACKFILL_DAYS} days back: the hub takes them in the first run after the check's "
                        f"link and drops them with no words in later runs, and its value shows at once. Save the "
                        f"check in this task, also an existing one (as an edit, also with no change), so that {parent} "
                        f"can read it.\n\n{KPI_DATA_RULE}\n\nWhen the source does not hold the data, say what "
                        f"{measured}'s "
                        f"work must add so that it does (for example, a tag that marks which tickets were answered "
                        f"with its draft): such a field may select which records count, never the outcome."),
            "done_when": (f"Your check prints the value of {r['name']} as a `kpi` line, and your result names the "
                          f"check, the metric, the query and the count behind the value, every input that the code "
                          f"reads and who can write each, whether the source keeps the history that the rule needs, "
                          f"and what {measured}'s work must do for the data to exist."),
            "why": f"{setter} {'changed' if by else 'set'} the KPI {r['name']} on {measured}, and {measuring} measures "
                   f"it."}


def kpi_days_words(start, end):
    """The days of a window in the fleet's time zone, as a KPI line names them: "15-22 Nov", "28 Oct-4 Nov"."""
    import datetime
    tz = goal_settings()[2]
    a, b = (datetime.datetime.fromtimestamp(x, tz) for x in (start, end))
    if a.year != b.year:
        return f"{a.day} {a:%b %Y}-{b.day} {b:%b %Y}"
    return f"{a.day}-{b.day} {b:%b}" if a.month == b.month else f"{a.day} {a:%b}-{b.day} {b:%b}"


def kpi_line(r, reader):
    """One KPI in a standing block: its name, its level, its words and its part (spec 7.4), and for a reader with a
    shell its newest judged value with the days that it measures, and whether that value is on target (KPIs version 2,
    4.5: the owner asks for awareness, and his first proposal, "the value, the target and the trend" in each session,
    is what he praised on 20 November 2026). A reader whose Shell box is off gets no value: it cannot act on a number,
    and a number in each ticket session could only bend its ticket work. A new value is never news. A read."""
    whose = "" if reader == r["agent"] else f" of {r['agent']}"
    part = f" [{'your' if reader == r['agent'] else 'its'} part: {mask_secrets(r['agent_part'])}]" \
        if r["agent_part"] else ""
    head = f"{iref(r['id'])} KPI{whose} from {shown_role(r['author'])}: {r['name']}, {kpi_level(r)}"
    if not shell_off(reader):
        row = kpi_judged_newest(r["id"], r)
        days = kpi_days_words(row["at"] - r["window_days"] * KPI_DAY, row["at"]) if row else ""
        head += ("; no judged value yet" if not row else
                 f"; {kpi_value_text(r, row['value'])} for {days}, its newest judged value, and none since"
                 if r["kpi_state"] == "no_data" else      # its state: no value in its last window
                 f"; {kpi_value_text(r, row['value'])} for {days}, "
                 f"{'on' if kpi_shown_state(r, row['value']) == 'on' else 'off'} target")
    return f"{head}. {mask_secrets(r['words'])}{part}"


def kpi_rule_sentence(agent):
    """The hub's one sentence beside an agent's KPI lines (spec 7.4)."""
    parent = shown_role(kpi_parent(agent) or manager_name())
    return ("A KPI measures your work and never limits it: never skip a correct step, hide a fault or choose easier "
            "work to keep a number good, and never change a check or its query to move a number. Do your part of each "
            f"KPI. When you find a fault in a check that measures you, tell {parent} with message_agent. You never "
            f"change or end a KPI: propose a change to {parent} with message_agent, naming the owner's message "
            f"(M-<n>) when they asked for it.")


def chat_kpi_text(agent):
    """The owner chat's words about KPIs while the setting kpis is on (KPIs version 2, 4.4): the owner's words about
    the agent's own KPIs go to the agent that sets them, and a lead's chat sets its team's on his message, or passes
    his words on when its Shell box is off. A chat reads no KPI line (chat_recap_text)."""
    if not setting("kpis") or role_of(agent) not in ("worker", "lead"):
        return ""
    parent = kpi_parent(agent)
    text = (f" When the owner asks you to change one of your own KPIs, pass their words to {parent} with message_agent, "
            f"naming their message (M-<n>), and tell them that you did." if parent else "")
    if role_of(agent) == "lead" and not shell_off(agent):
        text += (" When the owner asks you to set, change or end a KPI of your team, do it here with set_kpi or "
                 "end_standing and their message in asked_by; see_history reads your team's KPIs.")
    elif role_of(agent) == "lead" and parent:
        text += f" The owner's words about a KPI of your team go the same way to {parent}."
    return text


def kpi_parent_text(agent):
    """The parent's lines (spec 7.4), for the session of a lead's team-results task and the fleet manager's brief,
    only while the setting kpis is on: the active agents whose tasks it gives that have no KPI, its KPIs whose setup
    finished with no link since, with the call that links each (kpi_setup_unlinked), and its KPIs whose setup ended
    with no check (kpi_dead_setups). Reads only: start_text runs inside admit_task's transaction."""
    if not setting("kpis"):
        return ""
    held = {r["agent"] for r in read_rows("SELECT DISTINCT agent FROM standing WHERE kind='kpi' AND ended IS NULL")}
    none = [n for n in agents() if n != agent and n not in held and agent_active(n) and role_of(n) != "manager"
            and task_giver(n) == agent]
    unlinked = kpi_unlinked_setups(agent)       # a setup that finished links nothing by itself: they get no value
    dead = kpi_dead_setups(agent, before=now() - KPI_DAY)     # as the step: its parent may act on it first
    return ((f"\nSet KPIs with set_kpi on the agents whose tasks you give that have no KPI: "
             f"{', '.join(name_and_role(n) for n in none)}.\n" if none else "") +
            (f"\nLink the KPIs whose setup finished: they get no value until you do. " + "; ".join(
                f"{r['name']} of {r['agent']}, {tref(r['setup_task'])}: {kpi_setup_call(r, kpi_setup_rules(r['setup_task']))}"
                for r in unlinked[:ITEMS_NAMED]) + (f"; and {len(unlinked) - ITEMS_NAMED} more" if len(unlinked) >
                                                    ITEMS_NAMED else "") + ".\n" if unlinked else "") +
            (f"\nSet up again or end the KPIs whose setup ended with no check: they get no value. " + "; ".join(
                f"{r['name']} of {r['agent']} ({iref(r['id'])}): {tref(r['setup_task'])} {kpi_setup_ended(r)}"
                for r in dead[:ITEMS_NAMED])
             + (f"; and {len(dead) - ITEMS_NAMED} more" if len(dead) > ITEMS_NAMED else "")
             + f". A new setup is set_kpi(id, measured_by=...).\n" if dead else ""))


def kpi_readable(caller):
    """The ids of the rules that a lead may read beside its own (spec 5.1): a rule that the measuring agent saved in the
    setup task of a KPI that the lead sets, and a rule that such a KPI links: of its own team, and of its whole subtree
    (KPIs version 2, 4.4: every level above the parent sets and links). Read only: may_control still refuses."""
    if role_of(caller) != "lead":
        return set()
    mine = [r for r in read_rows('SELECT agent, "check", setup_task FROM standing WHERE kind=\'kpi\' AND ended IS '
                                 'NULL') if kpi_rank(caller, r["agent"]) is not None]
    ids = {r["check"] for r in mine if r["check"]}
    setups = [r["setup_task"] for r in mine if r["setup_task"]]
    if setups:
        ids |= {h["trigger_id"] for h in read_rows(
            f"SELECT DISTINCT trigger_id FROM trigger_history WHERE saved_by_task IN ({','.join('?' * len(setups))})",
            tuple(setups))}
    if not ids:
        return set()
    # and only while the rule's agent is in the lead's subtree: a measurer that moved away takes its rules
    return {t["id"] for t in read_rows(f"SELECT id, agent FROM triggers WHERE id IN ({','.join('?' * len(ids))})",
                                       tuple(ids)) if t["agent"] == caller or kpi_rank(caller, t["agent"]) is not None}


def t_set_kpi(agent, a):
    if not setting("kpis"):
        raise ToolError(KPIS_OFF)
    if shell_off(agent) or contact_session(agent):
        raise ToolError("set_kpi is for a session of your own work, never one that a person's message drives.")
    chat = chat_context(agent)      # a lead's owner chat sets a KPI on the owner's word alone (4.4)
    if chat and a.get("asked_by") in (None, ""):
        raise ToolError("In your owner chat, set_kpi takes the owner's message to you that asks for it, in asked_by: "
                        "M-<n>, as read_messages gives it.")
    task = None if chat else session_task(agent, a)
    said = {k: str(a[k]) for k in ("name", "words", "how", "agent_part", "unit", "metric") if a.get(k)}
    guard(agent, *said.values())
    clean = dict(zip(said, pattern_line(*said.values())))       # B-790: before the first write of each path
    if _PATTERN_MARKERS.search(clean.get("metric", "")):        # a name with a marker in it is none that a check prints
        raise ToolError("metric reads as a key, so nothing was written. Give the metric a plain name, for example "
                        "drafts_sent.")
    a = dict(a, **clean)
    if a.get("id") in (None, ""):
        return kpi_new(agent, a, task)
    r = kpi_item(parse_item(a["id"]))
    refused = kpi_may_set(agent, r["agent"])
    if refused:
        raise ToolError(refused)
    if a.get("agent") not in (None, "", r["agent"]):
        raise ToolError(f"{iref(r['id'])} measures {r['agent']}: a KPI stays with its agent. Set a new one on "
                        f"{a['agent']}.")
    asked = kpi_asked(agent, r["agent"], a)
    if a.get("check") not in (None, ""):
        mixed = [k for k in ("name", "words", "direction", "number", "unit", "window_days", "measured_by")
                 if a.get(k) not in (None, "")]
        if mixed:
            raise ToolError(f"A link takes id, check, how, agent_part and metric. Change {', '.join(mixed)} in a call "
                            f"of its own.")
        return kpi_link(agent, r, a, task, asked)
    return kpi_change(agent, r, a, task, asked)


def kpi_news_rows(item, t0, by_agent, by_task, new=False):
    """Inside a transaction: the running sessions that KPI I-<item> steers read its set, change or link at once
    (standing_news_rows). A new value is never news."""
    r = DB.execute("SELECT * FROM standing WHERE id=?", (item,)).fetchone()
    standing_news_rows(r, "new" if new else "changed", by_agent, by_task, t0)


def kpi_new(agent, a, task):
    target = str(a.get("agent") or "").strip()
    refused = kpi_may_set(agent, target)
    if refused:
        raise ToolError(refused)
    kpi_route(target)               # an agent that no hub task reaches gets no KPI (spec 7), in the route's words
    owner, note = kpi_asked(agent, target, a)
    f = kpi_fields(a)
    same = read_row("SELECT id FROM standing WHERE agent=? AND kind='kpi' AND ended IS NULL AND name=?",
                    (target, f["name"]))
    if same:
        raise ToolError(f"{iref(same['id'])} of {target} has this name: change it with set_kpi(id=\"{iref(same['id'])}"
                        f"\", ...), or give the new KPI a name of its own.")
    measuring = kpi_measuring(agent, target, a.get("measured_by"))
    if measuring != agent:
        kpi_route(measuring)
    t0, reads = now(), save_provenance(agent)[1]
    with transaction():
        item = unused_id("standing")
        DB.execute("INSERT INTO standing(id,agent,scope,kind,words,number,author_kind,author,created,name,direction,"
                   "unit,window_days,metric,kpi_state,state_since,measured_by) VALUES(?,?,'agent','kpi',?,?,'agent',?,?,"
                   "?,?,?,?,?,'no_data',?,?)", (item, target, f["words"], f["number"], agent, t0, f["name"],
                                                f["direction"], f["unit"], f["window_days"], f["metric"], t0, measuring))
        r = DB.execute("SELECT * FROM standing WHERE id=?", (item,)).fetchone()
        setup = kpi_step_rows(measuring, kpi_setup_fields(r, measuring), t0).get("task") if measuring != agent \
            else None
        DB.execute("UPDATE standing SET setup_task=? WHERE id=?", (setup, item))
        kpi_change_row(item, agent, f"set: {f['name']}: {f['words']} ({kpi_level(r)} over {f['window_days']} days, "
                                    f"metric {f['metric']}"
                                    + (f", measured by {measuring}" if measuring != target else "") + ")", t0, reads,
                       [k for k in KPI_LOCK_FIELDS if k != "check" and (k != "measured_by" or a.get("measured_by"))],
                       owner, setup)
        kpi_news_rows(item, t0, agent, task, new=True)
        log_row(agent, f"set the KPI {iref(item)} on {target}")
    reader = read_row("SELECT requester FROM tasks WHERE id=?", (setup,))["requester"] if setup else None
    return (f"Set {iref(item)} on {target}: {f['name']}, {kpi_level(r)} over {f['window_days']} days. "
            + (f"{tref(setup)} asks {measuring} to build its check. When its result comes, read the check, its "
               f"inputs and who can write each, and link it with set_kpi(id=\"{iref(item)}\", check, how, "
               f"agent_part), or send it back." if setup and reader == agent else
               f"{tref(setup)} asks {measuring} to build its check, and {name_and_role(reader)} reads its result and "
               f"links it." if setup else
               f"You measure it yourself: write a line check of your own that prints \"kpi {f['metric']} <value>\", "
               f"then link it with set_kpi(id=\"{iref(item)}\", check, how, agent_part).")
            + f" {target}'s sessions start with its words. Each value shows at once; its steps judge values from the "
              f"link, or from one window after it when {target} has a part." + note)


def kpi_change(agent, r, a, task, asked=(None, "")):
    owner, note = asked
    f = {k: v for k, v in kpi_fields(a, r).items() if v != r[k]}
    if f.get("name") and read_row("SELECT id FROM standing WHERE agent=? AND kind='kpi' AND ended IS NULL AND name=? "
                                  "AND id<>?", (r["agent"], f["name"], r["id"])):
        raise ToolError(f"Another KPI of {r['agent']} has this name.")
    by = a.get("measured_by") not in (None, "")
    measuring = kpi_measuring(agent, r["agent"], a.get("measured_by")) if by else kpi_measuring_agent(r)
    if not f and not by:
        return f"{iref(r['id'])} already says this. Nothing changed."
    again = by or any(k in f for k in ("words", "window_days", "metric"))   # spec 6: the link clears, a new setup
    if not again and kpi_measure(r) and ("unit" in f or "direction" in f):      # its link stays: so must its shape
        wrong = hub_measure_wrong(kpi_measure(r), f.get("unit", r["unit"]), f.get("direction", r["direction"]))
        if wrong:
            raise ToolError(f"{wrong} {iref(r['id'])} is linked to it, so nothing changed.")
    # a change that clears a link needs the link's rank too, and records no choice of a link ("check")
    names = set(f) | ({"measured_by"} if by else set()) | ({"check"} if again and (r["check"] or r["source"])
                                                             else set())
    # direction and unit say what the number means: a change of them needs the number's lock too
    refused = kpi_locked(agent, r, names, owner) or (kpi_locked(agent, r, {"number"}, owner, same=False)
                                                     if {"direction", "unit"} & set(f) else None)
    if refused:
        raise ToolError(refused + note)
    if again and not by and shell_off(measuring):
        raise ToolError(f"{measuring}, which measured {r['name']}, has its Shell box off and writes no check: name who "
                        f"measures it with measured_by in the same call.")
    if again and not by and not kpi_measurer_ok(r):
        raise ToolError(f"{measuring}, which measured {r['name']}, is no agent whose tasks "
                        f"{kpi_giver_words(agent, r)} now: name who measures it with measured_by in the same call.")
    if again and measuring != agent:
        kpi_route(measuring)
    t0, reads = now(), save_provenance(agent)[1]
    with transaction():
        sets = dict(f)
        if again:
            sets.update({"check": None, "linked_at": None, "link_digest": None, "source": None, "how": None,
                         "agent_part": None, "judge_after": None,
                         "kpi_state": "no_data", "state_since": t0, "parent_event": None, "measured_by": measuring})
            for key in ("off_task", "parent_task"):         # a step that ended clears; an open one keeps its marker
                if r[key] and kpi_step_end(r, key) is not None:
                    sets[key] = None
        DB.execute(f"UPDATE standing SET {', '.join(chr(34) + k + chr(34) + '=?' for k in sets)} WHERE id=?",
                   (*sets.values(), r["id"]))
        if any(k in f for k in ("words", "window_days", "metric")) or (again and r["source"]):
            DB.execute("DELETE FROM kpi_points WHERE item=?", (r["id"],))     # they measured something else (4.2)
        setup = None
        if again:
            now_r = DB.execute("SELECT * FROM standing WHERE id=?", (r["id"],)).fetchone()
            setup = kpi_step_rows(measuring, kpi_setup_fields(now_r, measuring, agent), t0).get("task") \
                if measuring != agent else None
            DB.execute("UPDATE standing SET setup_task=? WHERE id=?", (setup, r["id"]))
            kpi_setup_done_rows(r, f"{agent} changed the KPI {iref(r['id'])}", t0, setup)   # the old one is replaced
            kpi_step_over_rows(r["id"])
        elif "direction" in f or "number" in f:
            kpi_state_rows(r["id"], t0, steps=False)    # the state from the newest counting value, at the new level
        kpi_change_row(r["id"], agent, "changed: " + "; ".join(
            [f"{k} to {item_number(v) if isinstance(v, float) else v}" for k, v in f.items()]
            + ([f"measured by {measuring}"] if by else [])), t0, reads, sorted(names - {"check"}), owner, setup)
        kpi_news_rows(r["id"], t0, agent, task)
        log_row(agent, f"changed the KPI {iref(r['id'])} of {r['agent']}")
    if not again:
        return f"Changed {iref(r['id'])}. Its link and its values stay." + note
    return (f"Changed {iref(r['id'])}. Its link cleared: its steps judge values again from the next link. " +
            (f"{tref(setup)} asks {measuring} to build its check." if setup else
             "You measure it yourself: link a line check of your own with set_kpi.") + note)


def kpi_code_read(rule, setup):
    """True when the code of wake-up rule `rule` now is code that a KPI's parent read in its setup task: newest first,
    a save in `setup` (also one that changed nothing: an existing check saved again) comes before any save elsewhere
    that changed the rule's check (its create, or an edit of its check). A read."""
    for h in read_rows("SELECT detail, saved_by_task FROM trigger_history WHERE trigger_id=? AND action IN "
                       "('create','edit') ORDER BY id DESC", (rule,)):
        if setup is not None and h["saved_by_task"] == setup:
            return True
        detail = json.loads(h["detail"] or "{}")
        if "check" in (detail.get("created") or {}) or "check" in (detail.get("changed") or {}):
            return False
    return False


def kpi_setup_done_rows(r, why, t0, setup=None):
    """Inside a transaction: KPI row r's setup task, while it is open, is no longer needed (why: who did what); its
    agent hears it and delivers, and `setup`, when given, replaces it."""
    in_transaction("kpi_setup_done_rows")
    if r["setup_task"] and kpi_step_end(r, "setup_task") is None:
        old = DB.execute("SELECT owner FROM tasks WHERE id=?", (r["setup_task"],)).fetchone()
        DB.execute(EVENT, (old["owner"], "say", r["setup_task"], f"[hub] {why}, so this setup is no longer needed"
                           + (f": {tref(setup)} replaces it" if setup else "") + ". Deliver this task with what you "
                           "have, and change nothing more for it.", t0, "{}"))


def kpi_setup_rules(task_id):
    """The wake-up rules that a KPI's setup task saved (trigger_history saved_by_task), not deleted, oldest first."""
    return [t["id"] for t in read_rows(
        "SELECT DISTINCT t.id FROM trigger_history h JOIN triggers t ON t.id=h.trigger_id WHERE h.saved_by_task=? AND "
        "t.state!='deleted' ORDER BY t.id", (task_id,))]


def kpi_unlinked_setups(parent=None, accepted=False):
    """The active KPIs whose setup task finished (state completed) with a rule that it saved and that have had no link
    since that setup began: of one parent, or of all; with accepted, only those whose setup's result was accepted, else
    also those not checked yet (one that was given back waits for its new setup). A
    link that a deleted rule or a move removed later (kpi_unlink_rows) is no gap of the setup: that KPI has its own
    step. A setup that saved no rule says why in its result (the source holds no data yet). Read only."""
    rows = read_rows('SELECT s.* FROM standing s JOIN tasks t ON t.id=s.setup_task WHERE s.kind=\'kpi\' AND '
                     's.ended IS NULL AND s."check" IS NULL AND s.source IS NULL AND t.state=\'completed\''
                     + (' AND t.accepted=1' if accepted else ' AND (t.accepted IS NULL OR t.accepted=1)')
                     + ' AND EXISTS (SELECT 1 FROM trigger_history h '
                     'JOIN triggers g ON g.id=h.trigger_id WHERE h.saved_by_task=t.id AND g.state!=\'deleted\') '
                     'AND NOT EXISTS (SELECT 1 FROM kpi_changes c '
                     'WHERE c.item=s.id AND c.at>=t.created AND c.words LIKE \'linked to %\') ORDER BY s.id')
    return [r for r in rows if r["agent"] in agents() and (parent is None or kpi_parent(r["agent"]) == parent)]


KPI_SETUP_ENDED = {"failed": "failed", "rejected": "was rejected", "canceled": "was canceled",
                   "completed": "finished with no check", "given back": "was given back"}


def kpi_setup_ended(r):
    """How the setup of a row of kpi_dead_setups ended, in a few words."""
    return KPI_SETUP_ENDED["given back" if r["setup_state"] == "completed" and r["setup_accepted"] == 0 else
                           r["setup_state"]]


def kpi_dead_setups(parent=None, before=None):
    """The active KPIs with no link whose setup task ended with no working check: it failed, was rejected or canceled,
    finished with no rule that it saved and that still stands, or was given back (check_result accepted false); with
    no link since that setup began, and no open task that follows the setup at any depth (the parent's own follow-up).
    Of one parent, or of all; with before, only those whose setup and its follow-ups all ended before that time. On 25 November 2026 five of the eleven KPIs with
    no value in the owner's fleet were such (two failed, two canceled, one finished with no rule), and no step reached
    them. Read only."""
    rows = read_rows('SELECT s.*, t.state AS setup_state, t.accepted AS setup_accepted, t.what AS setup_what, '
                     'COALESCE(t.delivered, t.last_activity, t.created) AS setup_end FROM standing s JOIN tasks t ON '
                     't.id=s.setup_task WHERE s.kind=\'kpi\' AND s.ended IS NULL AND s."check" IS NULL AND '
                     's.source IS NULL AND (t.state IN (\'failed\', \'rejected\', \'canceled\') OR '
                     '(t.state=\'completed\' AND (t.accepted=0 OR NOT EXISTS (SELECT 1 FROM trigger_history h JOIN '
                     'triggers g ON g.id=h.trigger_id WHERE h.saved_by_task=t.id AND g.state!=\'deleted\')))) AND '
                     'NOT EXISTS (SELECT 1 FROM kpi_changes c WHERE c.item=s.id AND c.at>=t.created AND c.words LIKE '
                     '\'linked to %\') ORDER BY s.id')
    out = []
    for r in rows:
        if r["agent"] not in agents() or (parent is not None and kpi_parent(r["agent"]) != parent):
            continue
        # the tasks that follow the setup, at any depth: one that still runs takes the work on, and the last end of
        # them starts the day of grace
        end, ids, seen, running = r["setup_end"] or 0, [r["setup_task"]], set(), False
        while ids and not running and len(seen) < 100:
            seen.update(ids)
            later = read_rows(f"SELECT id, state, COALESCE(delivered, last_activity, created) AS done FROM tasks "
                              f"WHERE follows IN ({','.join('?' * len(ids))})", tuple(ids))
            running = any(k["state"] not in TERMINAL for k in later)
            end = max([end] + [k["done"] or 0 for k in later])
            ids = [k["id"] for k in later if k["id"] not in seen]
        if not running and (before is None or end < before):
            out.append(r)
    return out


def kpi_setup_call(r, rules):
    """The set_kpi call that links KPI row r, with the rule that its setup saved when there is one."""
    return (f"set_kpi(id=\"{iref(r['id'])}\", check={rules[0] if len(rules) == 1 else '<its rule>'}, how=..., "
            f"agent_part=...)" + (f" (the rules that it saved: {', '.join(map(str, rules))})" if len(rules) > 1 else ""))


def kpi_setup_unlinked(agent, t):
    """check_result's accept of task row t: refused while t is the finished setup task of an active KPI with no link
    that `agent` may link (its parent or an agent above it), with the call that links it. On 22 and 23 November 2026
    ten setups with working checks were accepted in the owner's fleet and none was linked, so 22 of its 24 KPIs got no
    value. A link accepts the setup's result itself (kpi_setup_accept_rows); a setup that failed or saved no rule is
    accepted as always; for one accepted before, the parent gets the step "Link <name>" (kpi_link_step_rows)."""
    if t["state"] != "completed" or not setting("kpis"):
        return
    r = read_row('SELECT * FROM standing WHERE kind=\'kpi\' AND ended IS NULL AND setup_task=? AND "check" IS NULL '
                 'AND source IS NULL', (t["id"],))
    rules = kpi_setup_rules(t["id"]) if r and kpi_rank(agent, r["agent"]) is not None else []
    if not rules:                   # none saved: its result says why the source holds no data yet
        return
    raise ToolError(f"{tref(t['id'])} is the setup of the KPI {iref(r['id'])} ({r['name']}) of "
                    f"{name_and_role(r['agent'])}, which has no link yet, so it gets no value. Read the check that it "
                    f"saved, then link it: "
                    f"{kpi_setup_call(r, rules)}, which accepts this result too. If the check is not "
                    f"right, or cannot measure it yet, give the result back with check_result(accepted=false, "
                    f"note=why) and open a new setup with set_kpi(id=\"{iref(r['id'])}\", measured_by=...), which "
                    f"asks for the check again.")


def kpi_setup_accept_rows(r, t0):
    """Inside a transaction: a link of KPI row r accepts the result of its finished setup task that nobody checked:
    the link is that check (kpi_setup_unlinked)."""
    in_transaction("kpi_setup_accept_rows")
    if r["setup_task"]:
        DB.execute("UPDATE tasks SET accepted=1, checked_at=?, check_note=? WHERE id=? AND state='completed' AND "
                   "accepted IS NULL", (t0, f"accepted by the link of the KPI {iref(r['id'])}", r["setup_task"]))


def kpi_link(agent, r, a, task, asked=(None, "")):
    new_measure = str(a.get("check") or "").startswith("hub:") and r["source"] != str(a["check"]).strip()
    refused = kpi_locked(agent, r, {"check", "measured_by"} if new_measure else {"check"}, asked[0])  # 4.4: it
    if refused:                     # measures in place of the measurer
        raise ToolError(refused + asked[1])
    if str(a.get("check") or "").startswith("hub:"):        # KPIs version 2 (4.3): a hub measure, with no check
        return kpi_link_measure(agent, r, a, task, str(a["check"])[4:], asked)
    measuring = kpi_measuring_agent(r)
    if not kpi_measurer_ok(r):
        raise ToolError(f"{measuring}, which was to measure {r['name']}, is no agent whose tasks "
                        f"{kpi_giver_words(agent, r)} now: name who measures it with set_kpi(id=\"{iref(r['id'])}\", "
                        f"measured_by).")
    if not setting("checks.lines"):
        raise ToolError("This fleet takes no check that prints lines yet (the setting checks.lines), so no check can "
                        "measure a KPI.")
    try:
        rule = wakeups.trigger_ref(a.get("check"))
    except wakeups.Refused:
        raise ToolError("check is the number of a wake-up rule, for example 7.") from None
    t = read_row("SELECT * FROM triggers WHERE id=?", (rule,))
    if not t or t["state"] == "deleted" or t["agent"] != measuring or t["created_by"] != measuring:
        raise ToolError(f"check is a wake-up rule that {measuring}, which measures {r['name']}, saved for itself: its "
                        f"own line check with saved code.")
    spec = json.loads(t["check_spec"]) if t["check_spec"] else None
    # KPIs version 2 (4.7): a duty's watch measures a KPI too; attach_watch makes a linked rule one anyway
    if not spec or spec.get("code") != "saved" or wakeups.is_read(spec) or not wakeups.is_lines(spec) or \
            send_rule(t) is not None or reminder_rule(t):
        raise ToolError(f"Wake-up rule {rule} is no line check with saved code of its own: a read, a reminder, a rule "
                        f"that sends and a value check measure no KPI.")
    digest = kpi_digest(spec)       # KPIs version 2 (4.2): the same rule with new code is a new link
    same = r["check"] == rule and r["link_digest"] == digest
    if not same and role_of(agent) == "lead" and measuring != agent and not kpi_code_read(rule, r["setup_task"]):
        raise ToolError(f"Wake-up rule {rule}'s code now was not saved in {r['name']}'s setup task"
                        + (f" {tref(r['setup_task'])}" if r["setup_task"] else "") + f", so you have not read it: ask "
                        f"{measuring} to save it there (an edit of an existing check counts), then read it and link "
                        f"it. A setup task that ended gives no new read: set_kpi(id, measured_by) opens a new one."
                        + (f" That call is not yours now: {locked}" if (locked := kpi_locked(
                            agent, r, {"measured_by", "check"}, asked[0])) else ""))
    if "reports" in (spec.get("inputs") or []) and measuring != r["agent"]:
        raise ToolError(f"Wake-up rule {rule} reads the input reports, which gives the typed reports to {measuring}'s "
                        f"own duties, not to {r['agent']}'s: only a check of {r['agent']}'s own can read them for it.")
    metric = str(a.get("metric") or "").strip()
    if metric and metric != r["metric"]:
        raise ToolError(f"{iref(r['id'])}'s metric is {r['metric']}. To change it, use set_kpi(id, metric) without "
                        f"check, which opens a new setup.")
    how = item_field(a.get("how"), "how")
    part = " ".join(str(a.get("agent_part") or "").split())
    if len(part) > STANDING_FIELD_MAX:
        raise ToolError(f"agent_part is at most {STANDING_FIELD_MAX} characters, or empty.")
    if same and r["how"] == how and (r["agent_part"] or "") == part:
        return f"{iref(r['id'])} is linked to wake-up rule {rule} already. Nothing changed."
    t0, reads = now(), save_provenance(agent)[1]
    if same:                        # new words of how or of the agent's part: the link stays
        with transaction():
            DB.execute("UPDATE standing SET how=?, agent_part=? WHERE id=?", (how, part or None, r["id"]))
            kpi_change_row(r["id"], agent, f"changed: how to {how}; the agent's part to {part or 'nothing'}", t0, reads,
                           ["check"], asked[0])
            kpi_news_rows(r["id"], t0, agent, task)
        return f"Changed how {iref(r['id'])} is measured and the agent's part. Its link and its values stay." + asked[1]
    with transaction():
        # the markers of steps that have ended clear (spec 6); an episode that is still marked is judged one window
        # after the new link
        kept = {key: r[key] if r[key] and kpi_step_end(r, key) is None else None
                for key in ("off_task", "parent_task")}
        marked = kept["off_task"] or kept["parent_task"]
        if r["source"]:             # from a hub measure to a check: its values measured something else
            DB.execute("DELETE FROM kpi_points WHERE item=?", (r["id"],))
        DB.execute('UPDATE standing SET "check"=?, linked_at=?, link_digest=?, source=NULL, how=?, agent_part=?, '
                   'judge_after=?, kpi_state=?, state_since=?, off_task=?, parent_task=?, parent_event=NULL WHERE id=?',
                   (rule, t0, digest, how, part or None, t0 + r["window_days"] * KPI_DAY if marked else None,
                    "no_data", t0, kept["off_task"], kept["parent_task"], r["id"]))
        quicker = kpi_check_often_rows(t, t0)
        kpi_step_over_rows(r["id"])
        kpi_setup_accept_rows(r, t0)
        kpi_change_row(r["id"], agent, f"linked to wake-up rule {rule}; how: {how}"
                                       + (f"; the agent's part: {part}" if part else ""), t0, reads, ["check"],
                       asked[0])
        kpi_news_rows(r["id"], t0, agent, task)
        log_row(agent, f"linked the KPI {iref(r['id'])} of {r['agent']} to wake-up rule {rule}")
    return (f"Linked {iref(r['id'])} to wake-up rule {rule}. {kpi_runs_text(t, quicker)}; each value shows at once, "
            f"and its first run may also print the {KPI_BACKFILL_DAYS} days before the "
            f"link, as \"kpi {r['metric']} <value> <unix-seconds>\". " +
            (f"Its steps judge values from one window after now ({r['window_days']} days), because {r['agent']} has a "
             f"part." if part else "Its steps judge values from now.") + asked[1])


def kpi_runs_text(t, quicker):
    """When the check of rule t that a KPI just linked runs, as the link's answer says it."""
    if t["state"] == "paused":
        by = "the owner" if t["paused_by"] in (None, "", "owner") else t["paused_by"]
        return f"It is paused by {by}, so it runs once it is resumed"
    if t["state"] != "active":
        return f"It is {t['state']}, so it does not run"
    if t["responsibility"]:
        return "It is a duty's watch: it runs now, and after that at its own times"
    return "It runs now" + (f", and every {KPI_CHECK_MINUTES} minutes from now on (its own times were slower)"
                            if quicker else "")


def kpi_check_often_rows(t, t0):
    """Inside a transaction: a check that a KPI links runs now and at least every KPI_CHECK_MINUTES minutes (KPIs
    version 2, 4.8; a quiet run costs no tokens). True when its own times were slower and the hub set the new ones,
    which its history says. A duty's watch runs once now, for its first value, and keeps its own times: its other
    lines wake its agent, so more runs would wake it more often, and a daily watch would lose its days and its time
    (the validator's findings of 23 November 2026)."""
    in_transaction("kpi_check_often_rows")
    if t["state"] != "active":
        return False
    if t["responsibility"]:
        DB.execute("UPDATE triggers SET next_due=? WHERE id=?", (t0, t["id"]))
        return False
    schedule = json.loads(t["schedule"])
    if schedule.get("kind") == "every" and schedule.get("minutes", KPI_CHECK_MINUTES + 1) <= KPI_CHECK_MINUTES:
        DB.execute("UPDATE triggers SET next_due=? WHERE id=?", (t0, t["id"]))
        return False
    quick = {"kind": "every", "minutes": KPI_CHECK_MINUTES}
    DB.execute("UPDATE triggers SET schedule=?, anchor=?, next_due=?, revision=revision+1, updated=? WHERE id=?",
               (json.dumps(quick), t0, t0, t0, t["id"]))
    record_trigger(t["id"], "hub", "edit", {"changed": {"schedule": {"before": schedule, "after": quick}},
                                            "why": "a KPI links this check: it runs at least every 15 minutes"}, t0)
    return True


def kpi_link_measure(agent, r, a, task, name, asked=(None, "")):
    """set_kpi's link of a hub measure (KPIs version 2, 4.3): the hub counts it from its own records, with no check
    and no measuring agent, and fills its past at once."""
    if name not in HUB_MEASURES:
        raise ToolError(f"check is a wake-up rule's number or a hub measure: "
                        f"{', '.join('hub:' + m for m in HUB_MEASURES)}.")
    metric = str(a.get("metric") or "").strip()
    if metric and metric != r["metric"]:
        raise ToolError(f"{iref(r['id'])}'s metric is {r['metric']}. To change it, use set_kpi(id, metric) without "
                        f"check, which opens a new setup.")
    wrong = hub_measure_wrong(name, r["unit"], r["direction"])
    if wrong:
        raise ToolError(f"{wrong} Change {iref(r['id'])} with set_kpi(id, unit, direction) first.")
    how = item_field(a.get("how"), "how")
    part = " ".join(str(a.get("agent_part") or "").split())
    if len(part) > STANDING_FIELD_MAX:
        raise ToolError(f"agent_part is at most {STANDING_FIELD_MAX} characters, or empty.")
    t0, reads = now(), save_provenance(agent)[1]
    if r["source"] == f"hub:{name}":       # new words of how or of the agent's part: the link stays, as kpi_link
        if r["how"] == how and (r["agent_part"] or "") == part:
            return f"{iref(r['id'])} is the hub measure {name} already. Nothing changed."
        with transaction():
            DB.execute("UPDATE standing SET how=?, agent_part=? WHERE id=?", (how, part or None, r["id"]))
            kpi_change_row(r["id"], agent, f"changed: how to {how}; the agent's part to {part or 'nothing'}", t0, reads,
                           ["check"], asked[0])
            kpi_news_rows(r["id"], t0, agent, task)
        return f"Changed how {iref(r['id'])} is measured and the agent's part. Its link and its values stay." + asked[1]
    with transaction():
        # as kpi_link: the markers of steps that have ended clear (spec 6), and an episode that is still marked is
        # judged one window after the new link
        kept = {key: r[key] if r[key] and kpi_step_end(r, key) is None else None
                for key in ("off_task", "parent_task")}
        marked = kept["off_task"] or kept["parent_task"]
        DB.execute("DELETE FROM kpi_points WHERE item=?", (r["id"],))     # a check's or another measure's (4.2)
        DB.execute('UPDATE standing SET "check"=NULL, linked_at=?, link_digest=NULL, source=?, how=?, agent_part=?, '
                   'judge_after=?, kpi_state=?, state_since=?, off_task=?, parent_task=?, parent_event=NULL WHERE id=?',
                   (t0, f"hub:{name}", how, part or None, t0 + r["window_days"] * KPI_DAY if marked else None,
                    "no_data", t0, kept["off_task"], kept["parent_task"], r["id"]))
        kpi_setup_done_rows(r, f"{agent} linked the KPI {iref(r['id'])} to the hub's own measure {name}", t0)
        kpi_measure_rows(DB.execute("SELECT * FROM standing WHERE id=?", (r["id"],)).fetchone(), t0, past=True)
        kpi_step_over_rows(r["id"])
        kpi_setup_accept_rows(r, t0)
        kpi_change_row(r["id"], agent, f"linked to the hub measure {name}; how: {how}"
                                       + (f"; the agent's part: {part}" if part else ""), t0, reads, ["check"],
                       asked[0])
        kpi_news_rows(r["id"], t0, agent, task)
        log_row(agent, f"linked the KPI {iref(r['id'])} of {r['agent']} to the hub measure {name}")
    lag = HUB_MEASURE_LAGS.get(name, 0)
    return (f"Linked {iref(r['id'])} to the hub measure {name}: the hub counts it from its own records at each event, "
            f"and its past {KPI_BACKFILL_DAYS} days show at once." +
            (f" A value is final {lag // KPI_DAY} days after its window ends; until then it shows the count so far, "
             f"and only final values are judged." if lag else "") + asked[1])


# ---- values, state and steps (spec 5.2, 5.3, 6)

def kpi_digest(spec):
    """The digest of the check that made a value: its code's sha256, its args and its form (spec 5.1), and the names
    of its inputs when it has some (plan v2 4.3), so a check with no input keeps the digest that its points hold."""
    seen = [spec.get(k) for k in ("sha256", "args", "form")] if spec else []
    if spec and spec.get("inputs"):
        seen.append(spec["inputs"])
    return hashlib.sha256(json.dumps(seen, sort_keys=True).encode()).hexdigest()[:12]


def kpi_linked(rule):
    """The active KPIs that wake-up rule `rule` measures. A read that commits nothing."""
    return read_rows("SELECT * FROM standing WHERE kind='kpi' AND ended IS NULL AND \"check\"=? ORDER BY id", (rule,))


# KPIs version 2 (~/dev/founderizer-plans/agent-kpis-v2/plan.md, 4.2 and 4.8): every value of a KPI is shown at once,
# on the owner's tab and in its large value; the steps judge only live values from the link, or from one window after
# it when the agent must change its work for the data to exist (agent_part). A value of a hub measure with a lag is
# judged only once its lag has passed and the hub counted it again.
KPI_BACKFILL_DAYS = 56          # a check's past values reach this far back from the link
KPI_CHECK_MINUTES = 15          # a linked check runs at least this often (4.8)


def kpi_judge_from(r):
    """When KPI row r's live values start to be judged, or None before its link."""
    if not r["linked_at"]:
        return None
    return r["linked_at"] + (r["window_days"] * KPI_DAY if r["agent_part"] else 0)


def kpi_point_judged(r, p):
    """True when the point p of KPI row r (a kpi_points row) counts for its steps (4.2), as kpi_judged_newest takes
    it: live, from kpi_judge_from, and past its lag for a hub measure. A shown value is every value."""
    start = kpi_judge_from(r)
    lag = HUB_MEASURE_LAGS.get(kpi_measure(r) or "", 0)
    return start is not None and not p["backfill"] and p["at"] >= start and (
        not lag or (p["recorded"] or 0) >= p["at"] + lag)


def kpi_measure(r):
    """The hub measure that is KPI row r's source, or None for a check."""
    src = r["source"] or ""
    return src[4:] if src.startswith("hub:") else None


def kpi_judged_newest(item, r):
    """The newest judged value of KPI row r (4.2): live, from kpi_judge_from, and past its lag for a hub measure."""
    start = kpi_judge_from(r)
    if start is None:
        return None
    lag = HUB_MEASURE_LAGS.get(kpi_measure(r) or "", 0)
    return DB.execute("SELECT value, at FROM kpi_points WHERE item=? AND backfill=0 AND at>=? AND "
                      "(?=0 OR recorded>=at+?) ORDER BY at DESC LIMIT 1", (item, start, lag, lag)).fetchone()


def kpi_shown_state(r, value):
    """on, off or no_data for KPI row r's newest shown value (GET /ui/kpis `state`)."""
    if value is None:
        return "no_data"
    return "on" if (value >= r["number"] if r["direction"] == "at_least" else value <= r["number"]) else "off"


def kpi_record_rows(t, values, spec, t0, dated=()):
    """Inside check_result's transaction: the values of a run's `kpi` lines, for each active KPI that rule t measures
    and whose metric the run printed (spec 5.2, 5.3), while the rule's agent still measures it. One value for each
    day, the newest of the day, which today's runs replace; then the state and the next step. A past value (a dated
    line, KPIs version 2, 4.2) is taken only in the first recording run after the link, only while the check's digest
    is the one that the parent linked, only for a day before the link and at most KPI_BACKFILL_DAYS before it, and
    only for a day with no value. Its time is the end of that day's window, so a midnight belongs to the day before
    it. Gives the sentences for the run's reason: the dated values that the first run after a link did not take
    (4.2; a later run's go with no words, as its check prints them at each run), and a KPI that got no value because
    the check reads another agent's reports."""
    in_transaction("kpi_record_rows")
    day, digest, said = item_day(t0), kpi_digest(spec), []
    source = f"rule {t['id']} {digest}"
    for r in DB.execute("SELECT * FROM standing WHERE kind='kpi' AND ended IS NULL AND \"check\"=? ORDER BY id",
                        (t["id"],)).fetchall():
        past, taken = [(v, at) for m, v, at in dated if m == r["metric"]], 0
        if (r["metric"] not in values and not past) or t["agent"] != kpi_measuring_agent(r):
            continue
        if "reports" in (spec.get("inputs") or []) and t["agent"] != r["agent"]:    # an edit after the link
            said.append(f"It reads the input reports, which gives {t['agent']}'s own reports, not {r['agent']}'s, so "
                        f"it gave {r['name']} no value.")
            continue
        first = r["linked_at"] and not DB.execute("SELECT 1 FROM kpi_points WHERE item=? AND recorded>=? AND "
                                                  "recorded<>? LIMIT 1", (r["id"], r["linked_at"], t0)).fetchone()
        if past and first and r["link_digest"] == digest:
            linked_day = item_day(r["linked_at"])
            for value, at in past:      # at: the end of that day's window, so a midnight is the day before it
                if r["linked_at"] - KPI_BACKFILL_DAYS * KPI_DAY <= at <= r["linked_at"] and \
                        item_day(at - 1) < linked_day:
                    taken += 1
                    DB.execute("INSERT OR IGNORE INTO kpi_points(item,day,value,at,source,backfill,recorded) "
                               "VALUES(?,?,?,?,?,1,?)", (r["id"], item_day(at - 1), value, at - 1, source, t0))
        if past and first and taken < len(past):      # a later run's dated lines go with no words (4.2)
            said.append(f"{len(past) - taken} dated kpi line(s) were not taken: a KPI takes past days only in the "
                        f"first run after its link, from the code that its parent linked, for at most "
                        f"{KPI_BACKFILL_DAYS} days before the link.")
        if r["metric"] in values:
            DB.execute("INSERT INTO kpi_points(item,day,value,at,source,backfill,recorded) VALUES(?,?,?,?,?,0,?) "
                       "ON CONFLICT(item,day) DO UPDATE SET value=excluded.value, at=excluded.at, "
                       "source=excluded.source, backfill=0, recorded=excluded.recorded WHERE excluded.at>=kpi_points.at",
                       (r["id"], day, values[r["metric"]], t0, source, t0))
            DB.execute("UPDATE standing SET progress=? WHERE id=?", (values[r["metric"]], r["id"]))
        kpi_state_rows(r["id"], t0)
    return said


def kpi_measure_rows(r, t0, past=False):
    """Inside a transaction: the hub counts KPI row r's hub measure (4.3, 4.8): its value so far for the window that
    ends now, as today's live value; each other value that is not final yet, past ones too, again as its value so far
    (a repeat moves an earlier day at once, and its colour with it: the validator's finding of 23 November 2026); and,
    as final, each value of a day whose lag has passed since the hub last counted it; with past, also the past days
    before the link, as past values (HUB_MEASURES, hub_measure_past). Then the state and the next step. It commits
    nothing."""
    in_transaction("kpi_measure_rows")
    name = kpi_measure(r)
    measure = HUB_MEASURES.get(name or "")
    if measure is None or r["ended"]:
        return
    source, lag = f"hub {name}", HUB_MEASURE_LAGS.get(name, 0)
    if past and r["linked_at"]:
        for day, value, at in hub_measure_past(name, r["agent"], r["window_days"], r["linked_at"], KPI_BACKFILL_DAYS):
            if at < r["linked_at"] and day < item_day(r["linked_at"]):
                DB.execute("INSERT OR IGNORE INTO kpi_points(item,day,value,at,source,backfill,recorded) "
                           "VALUES(?,?,?,?,?,1,?)", (r["id"], day, value, at, source, t0))
    value = measure(r["agent"], t0, r["window_days"], lag=False, t0=t0)
    if value is not None:
        DB.execute("INSERT INTO kpi_points(item,day,value,at,source,backfill,recorded) VALUES(?,?,?,?,?,0,?) "
                   "ON CONFLICT(item,day) DO UPDATE SET value=excluded.value, at=excluded.at, source=excluded.source, "
                   "backfill=0, recorded=excluded.recorded WHERE excluded.at>=kpi_points.at",
                   (r["id"], item_day(t0), value, t0, source, t0))
    if lag:
        today = item_day(t0)
        for p in DB.execute("SELECT day, at FROM kpi_points WHERE item=? AND recorded<at+?",
                            (r["id"], lag)).fetchall():                 # a past day too: it shows, never judged
            if p["at"] + lag <= t0:     # final: its value and the time that makes it judged
                final = measure(r["agent"], p["at"], r["window_days"], lag=True, t0=t0)
                if final is None:
                    DB.execute("DELETE FROM kpi_points WHERE item=? AND day=?", (r["id"], p["day"]))
                else:
                    DB.execute("UPDATE kpi_points SET value=?, recorded=? WHERE item=? AND day=?",
                               (final, t0, r["id"], p["day"]))
            elif p["day"] != today:     # so far: its value only, so that it is still counted as final at its time
                so_far = measure(r["agent"], p["at"], r["window_days"], lag=False, t0=t0)
                if so_far is not None:
                    DB.execute("UPDATE kpi_points SET value=? WHERE item=? AND day=?", (so_far, r["id"], p["day"]))
    kpi_state_rows(r["id"], t0)


def kpi_measure_agents_rows(names, t0, ticket=None):
    """Inside a transaction: each event that changes a hub measure (a typed report, a cover, a case's close) counts
    again the hub-measure KPIs of these agents (4.8: at each event, not once a day), and with ticket (its reporting
    duty and key) of each agent whose duty got a report of that ticket."""
    in_transaction("kpi_measure_agents_rows")
    if not DB.execute("SELECT 1 FROM standing WHERE kind='kpi' AND ended IS NULL LIMIT 1").fetchone():
        return                      # a fleet with no KPI: report_defect and close_case read nothing more
    if ticket:
        names = list(names) + [x["agent"] for x in DB.execute(
            "SELECT DISTINCT rs.agent FROM duty_reports d JOIN responsibilities rs ON rs.id=d.to_duty WHERE "
            "d.from_duty=? AND d.ticket=?", ticket).fetchall()]
    for name in sorted(set(names) - {None}):
        for r in DB.execute("SELECT * FROM standing WHERE kind='kpi' AND ended IS NULL AND agent=? AND source LIKE "
                            "'hub:%' ORDER BY id", (name,)).fetchall():
            kpi_measure_rows(r, t0)


def kpi_step_end(r, key):
    """When the step of marker `key` of KPI row r ended (spec 6): its task's delivery or last activity once the task
    ended, the sending of an inbox message; None while the task is open. A step that is gone ended long ago."""
    if key == "parent_event":
        row = read_row("SELECT created FROM events WHERE id=?", (r[key],))
        return row["created"] if row else 0.0
    row = read_row("SELECT state, delivered, last_activity, created FROM tasks WHERE id=?", (r[key],))
    if row is None:
        return 0.0
    if row["state"] not in TERMINAL:
        return None
    return row["delivered"] or row["last_activity"] or row["created"]


def kpi_state_rows(item, t0, steps=True):
    """Inside a transaction: the state of KPI I-<item> from its newest value that counts, and its next step (spec 6).

    On or off at each newest counting value. With no marker set, an off value gives an agent with a shell its
    off-target task, and the parent of a Shell-off agent its still-off step at once. While a marker is set, the first
    counting off value at or after judge_after gives the parent the still-off step, once its last still-off task has
    ended. The episode's marker (the off-target task, else the parent's step) clears only at a counting value on target
    whose window lies wholly after that step ended; the other markers clear with it, but a still-off task that is
    open, which clears when it ends. steps False: the state alone, at a change of the level."""
    in_transaction("kpi_state_rows")
    r = DB.execute("SELECT * FROM standing WHERE id=?", (item,)).fetchone()
    row = kpi_judged_newest(item, r) if r else None     # KPIs version 2: only judged values move the state and steps
    if not r or r["ended"] or not row:
        return
    value, at, window = row["value"], row["at"], r["window_days"] * KPI_DAY
    on = value >= r["number"] if r["direction"] == "at_least" else value <= r["number"]
    state = "on" if on else "off"
    sets = {} if r["kpi_state"] == state else {"kpi_state": state, "state_since": at}
    if steps:                       # a value from after the step: the measurement is back
        kpi_step_over_rows(item, at)
    if steps:
        m = dict(r)
        if m["parent_task"] and m["judge_after"] is None and not m["off_task"] and not m["parent_event"] and \
                kpi_step_end(m, "parent_task") is not None:
            sets["parent_task"] = m["parent_task"] = None           # it outlived its episode, and has ended now
        key = next((k for k in ("off_task", "parent_task", "parent_event") if m[k]), None)
        if on:
            end = kpi_step_end(m, key) if key else None
            if end is not None and at >= end + window:
                sets.update(off_task=None, parent_event=None, judge_after=None)
                if m["parent_task"] and kpi_step_end(m, "parent_task") is not None:
                    sets["parent_task"] = None
        elif key is None:
            step = kpi_off_rows(r, value, t0) if not shell_off(r["agent"]) else kpi_still_off_rows(r, value, t0)
            if step:
                sets.update(step, judge_after=t0 + window)
        elif m["judge_after"] and at >= m["judge_after"] and not kpi_parent_busy(m):
            step = kpi_still_off_rows(r, value, t0)
            if step:
                sets.update(step, judge_after=t0 + window)
    if sets:
        DB.execute(f"UPDATE standing SET {', '.join(k + '=?' for k in sets)} WHERE id=?", (*sets.values(), item))


def kpi_parent_busy(r):
    """True while the parent's last still-off task of KPI row r is open and the parent's own: a task of a parent that
    is no longer the parent holds no step of the new one."""
    if not r["parent_task"] or kpi_step_end(r, "parent_task") is not None:
        return False
    row = DB.execute("SELECT owner FROM tasks WHERE id=?", (r["parent_task"],)).fetchone()
    return bool(row) and row["owner"] == kpi_parent(r["agent"])


def kpi_weeks(r, t0, weeks):
    """The periods of 7 days that end at t0, oldest first, each with its newest value and whether that value counts
    (spec 5.3: a week's value is the newest value inside it; a week with none has none). A read."""
    rows = read_rows("SELECT value, at, backfill, recorded FROM kpi_points WHERE item=? AND at>? AND at<=? ORDER BY "
                     "at", (r["id"], t0 - weeks * 7 * KPI_DAY, t0))
    out = []
    for n in range(weeks, 0, -1):
        end, start = t0 - (n - 1) * 7 * KPI_DAY, t0 - n * 7 * KPI_DAY
        inside = [x for x in rows if start < x["at"] <= end]
        last = inside[-1] if inside else None
        # counts: shown, for the owner's tab (KPIs version 2, 4.2); judged: it counts for the steps, for an agent
        out.append({"start": start, "end": end, "value": last["value"] if last else None,
                    "at": last["at"] if last else None, "counts": bool(last),
                    "judged": bool(last) and kpi_point_judged(r, last)})
    return out


KPI_ITEM_KINDS = {"instruction": "an instruction", "target": "a target", "kpi": "a KPI"}


def kpi_who(by, plain):
    """Who made a mark: for the owner (plain), its agent as his apps name it (shown_role); for an agent, its name."""
    if by in ("hub", "owner"):
        return "the hub" if by == "hub" else "the owner"
    if not plain:
        return by
    return shown_role(by) if by in agents() else standing_who(by) if str(by).startswith("P-") else "an agent"


def kpi_marks(r, start, end, plain=False):
    """The change marks of KPI row r between two times (spec 7.5), oldest first, as (time, words): a change of this KPI
    (who did it, and after how many outside texts), a new digest of the check that made its values ("Check changed"),
    a change of the agent's model or effort, of one of its duties, and of a standing item that it holds. plain: the
    owner's words (GET /ui/kpis), with roles and no code; else an agent's, with the codes. A read."""
    out = []
    for c in read_rows("SELECT at, by, words, outside_reads FROM kpi_changes WHERE item=? AND at>? AND at<=? ORDER BY "
                       "at", (r["id"], start, end)):
        who = kpi_who(c["by"], plain)
        if not plain:
            out.append((c["at"], f"{who} {c['words']}" + (f" (after {c['outside_reads']} outside texts)"
                                                          if c["outside_reads"] else "")))
            continue
        kind = c["words"].split(":", 1)[0].split(" ", 1)[0]
        out.append((c["at"], {"set": f"{who} set the KPI", "changed": f"{who} changed the KPI",
                              "linked": f"{who} linked its check", "ended": f"{who} ended the KPI",
                              "link": "Its check's link cleared"}.get(kind, f"{who} changed the KPI")))
    seen = None
    for p in read_rows("SELECT at, source FROM kpi_points WHERE item=? AND at<=? AND backfill=0 ORDER BY at",
                       (r["id"], end)):          # a past value shows a day, never when the check's code changed
        if seen is not None and p["source"] != seen and p["at"] > start:
            out.append((p["at"], "Check changed"))
        seen = p["source"]
    out += kpi_agent_marks(r["agent"], start, end, r["id"], plain)
    return sorted(out, key=lambda m: m[0])         # by time; marks of one moment in the order they were made


def kpi_agent_marks(agent, start, end, item=None, plain=False):
    """The change marks of one agent between two times (spec 7.5), as (time, words): a change of its model or effort
    (model_changes), of one of its duties (duty_history, but its cases and their steps), and a standing item that it
    holds set or ended, with who did it. A read."""
    out = [(m["at"], f"{kpi_who(m['by'], plain)} changed its model or effort"
            + (f": {m['why']}" if m["why"] and not plain else ""))
           for m in read_rows("SELECT at, by, why FROM model_changes WHERE agent=? AND at>? AND at<=? ORDER BY at",
                              (agent, start, end))]
    out += [(d["ts"], f"{kpi_who(d['by'], plain)} changed one of its duties" if plain else
             f"{d['by']}: duty R-{d['responsibility']} {d['kind']}")
            for d in read_rows("SELECT h.ts, h.by, h.kind, h.responsibility FROM duty_history h JOIN responsibilities "
                               "d ON d.id=h.responsibility WHERE d.agent=? AND h.ts>? AND h.ts<=? AND h.kind NOT IN "
                               "('case_opened','case_closed','case_joined','step','learned') ORDER BY h.ts", (agent, start, end))]
    for x in read_rows("SELECT id, kind, author, created, ended, ended_by FROM standing WHERE agent=? AND id IS NOT ? "
                       "AND ((created>? AND created<=?) OR (ended>? AND ended<=?))",
                       (agent, item, start, end, start, end)):
        what = KPI_ITEM_KINDS.get(x["kind"], x["kind"])
        what = what if plain else f"{iref(x['id'])}, {what}"
        author = kpi_who(x["author"], plain) if x["author"] in agents() else standing_who(x["author"])
        if start < x["created"] <= end:
            out.append((x["created"], f"{author} set {what}"))
        if x["ended"] and start < x["ended"] <= end:
            out.append((x["ended"], f"{what[:1].upper() + what[1:]} ended"))
    return out


def kpi_week_lines(r, t0, weeks=8):
    """The last weeks of KPI row r for a task's details (spec 7.2, 7.3): each week's value, whether it counts, and the
    week's change marks."""
    out = []
    for w in kpi_weeks(r, t0, weeks):
        value = "no value" if w["value"] is None else kpi_value_text(r, w["value"]) + \
            ("" if w["judged"] else " (it counts for nothing: a past value, one before its steps judge, or one that is "
                                    "not final yet)")
        marks = "; ".join(words for _, words in kpi_marks(r, w["start"], w["end"]))
        out.append(f"- the week to {item_day(w['end'])}: {value}" + (f". Changes: {marks}" if marks else ""))
    return "\n".join(out)


def kpi_off_rows(r, value, t0):
    """Inside a transaction: the measured agent's off-target task (spec 7.2), as {"off_task": id}, or {} when no route
    reaches it now."""
    parent = shown_role(kpi_parent(r["agent"]))
    step = kpi_step_rows(r["agent"], {
        "title": f"{r['name']} is off target",
        "details": (f"Your KPI {iref(r['id'])} is off target: {full_stop(r['words'])} Its value is "
                    f"{kpi_value_text(r, value)}, where its level is {kpi_level(r)} over {r['window_days']} days.\n\n"
                    f"The last weeks:\n{kpi_week_lines(r, t0)}"),
        "done_when": (f"You found the cause and changed what is yours to change; or you showed with the data that the "
                      f"cause is outside your work; or you showed with the data that nothing in your work explains "
                      f"it, and changed nothing; or you proposed a change to {parent} with message_agent. A fault in "
                      f"the check: name it in your result, and leave the check as it is."),
        "why": f"The KPI {r['name']} is off target."}, t0)
    return {"off_task": step["task"]} if step.get("task") else {}


def kpi_still_off_rows(r, value, t0):
    """Inside a transaction: the parent's still-off step of KPI row r (spec 7.3): {"parent_task": id} for a lead, whose
    requester is the lead's own task_giver, in the job of the agent's off-target task; {"parent_event": id} for the
    fleet manager, whose new inbox message replaces its unread one; {} when no route reaches the parent now."""
    in_transaction("kpi_still_off_rows")
    parent, measured = kpi_parent(r["agent"]), shown_role(r["agent"])
    if shell_off(r["agent"]):
        off = f"{measured}'s Shell box is off, so it has no off-target task"
    elif not r["off_task"]:
        off = f"{measured} has no open off-target task now"
    elif kpi_step_end(r, "off_task") is None:
        off = f"{measured}'s off-target task is {tref(r['off_task'])}, still open: its questions reach " \
              f"{'you' if role_of(parent) == 'manager' else 'your team-results task'}"
    else:
        off = f"{measured}'s off-target task is {tref(r['off_task'])}, which has ended: read its result"
    task = {"title": f"{measured}: {r['name']} still off target",
            "details": (f"The KPI {iref(r['id'])} of {name_and_role(r['agent'])} is still off target: "
                        f"{full_stop(r['words'])} Its value is {kpi_value_text(r, value)}, where its level is "
                        f"{kpi_level(r)} over {r['window_days']} days. {off}.\n\nThe last weeks:\n"
                        f"{kpi_week_lines(r, t0)}"),
            "done_when": ("While the agent's task is still open, you named in your result what holds it (you settle "
                          "that in your team-results task); or you changed one thing that is yours to change (the "
                          "agent's model or effort, a duty, a standing instruction for your team, the KPI's check "
                          "through a new setup when a result named a fault; a grant, which you ask the fleet manager "
                          "for); or you showed with the data that the cause is outside your team's work; or you "
                          "changed the KPI because its words or level were wrong for the business, and said why, never "
                          "only because it is not met; or you sent a proposal with report_up when the fix needs money "
                          "or an account."
                          + (" A grant that the fleet already holds is your own step." if role_of(parent) == "manager"
                             else "")),
            "why": f"The KPI {r['name']} of {measured} stays off target."}
    step = kpi_step_rows(parent, task, t0, job=r["off_task"])
    if r["parent_event"] and step.get("event"):     # the new message replaces the unread one
        DB.execute("UPDATE events SET read_at=? WHERE id=? AND read_at IS NULL", (t0, r["parent_event"]))
    return {"parent_task": step["task"]} if step.get("task") else \
        {"parent_event": step["event"]} if step.get("event") else {}


def kpi_name_who_rows(r, why, t0):
    """Inside a transaction: the parent's step "Name who measures <name>" (spec 5.1, 6), a task for a lead and an inbox
    message for the fleet manager, when the link broke or nobody measures the KPI any more. Returns kpi_step_rows'
    answer: {} when no route reaches the parent now. Once the step is made, no change of the measurer or the link from
    before it locks them (kpi_locks): the parent can do what it asks, also when an agent above it, or the owner, set
    them."""
    in_transaction("kpi_name_who_rows")
    ends = kpi_locked(kpi_parent(r["agent"]), r, None, None) is None
    step = kpi_step_rows(kpi_parent(r["agent"]), {
        "title": f"Name who measures {r['name']}",
        "details": (f"{why} The KPI {iref(r['id'])} of {name_and_role(r['agent'])}: "
                    f"{full_stop(r['words'])} Its level: {kpi_level(r)} over {r['window_days']} days."),
        "done_when": (f"You named who measures it with set_kpi(id=\"{iref(r['id'])}\", measured_by), which opens its "
                      f"setup" + ("" if role_of(kpi_parent(r["agent"])) == "manager" else
                                  "; or you named yourself there and linked a line check of your own") +
                      "; or its check gives values again" +
                      ("; or you ended the KPI and said why." if ends else ".")),
        "why": f"Nobody measures the KPI {r['name']} of {shown_role(r['agent'])} now."}, t0)
    if step:
        DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   (f"kpi_name_who:{r['id']}", json.dumps({"at": t0, "task": step.get("task")})))
    return step


def kpi_step_over_rows(item, value_at=None):
    """Inside a transaction: the hub's step "Name who measures" of KPI I-<item> has done its work (kpi_locks): a new
    link, a change that opens a new setup, or a value judged at value_at, when that is after the step (a new spell of
    the daily pass needs one of them first)."""
    in_transaction("kpi_step_over_rows")
    key = f"kpi_name_who:{item}"
    if value_at is not None:
        row = DB.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
        if not row or value_at <= json.loads(row["v"])["at"]:
            return
    DB.execute("DELETE FROM kv WHERE k=?", (key,))


def kpi_unlink_rows(rule, why, t0, only=None):
    """Inside the transaction that deletes wake-up rule `rule`, or that moves an agent (only: that KPI's id): the link
    of each active KPI that the rule measures clears, and its parent gets the step "Name who measures <name>" (spec
    5.1)."""
    in_transaction("kpi_unlink_rows")
    for r in DB.execute("SELECT * FROM standing WHERE kind='kpi' AND ended IS NULL AND \"check\"=? ORDER BY id",
                        (rule,)).fetchall():
        if only is not None and r["id"] != only:
            continue
        DB.execute('UPDATE standing SET "check"=NULL, linked_at=NULL, kpi_state=\'no_data\', state_since=?, '
                   'judge_after=NULL WHERE id=?', (t0, r["id"]))
        kpi_change_row(r["id"], "hub", f"link to wake-up rule {rule} cleared: {why}", t0)
        kpi_name_who_rows(r, f"Its link to wake-up rule {rule} cleared: {why}", t0)


def kpi_moved_rows(t0):
    """Inside apply_team's transaction, after a change of who gives an agent its tasks: each KPI link clears whose
    measuring agent the parent can no longer read, one that is neither the parent nor an agent whose tasks the parent
    gives, after a move of the measured agent or of its measurer (spec 5.1)."""
    in_transaction("kpi_moved_rows")
    for r in DB.execute("SELECT * FROM standing WHERE kind='kpi' AND ended IS NULL AND \"check\" IS NOT NULL "
                        "ORDER BY id").fetchall():
        if r["agent"] not in agents():
            continue
        parent, measuring = kpi_parent(r["agent"]), kpi_measuring_agent(r)
        if measuring == parent or (measuring in agents() and task_giver(measuring) == parent):
            continue
        kpi_unlink_rows(r["check"], f"{measuring}, which measures it, is no agent whose tasks {parent} gives now, so "
                                    f"{parent} cannot read that check.", t0, only=r["id"])


KPI_REVIEW_DAYS = 56        # see_history(what="kpis")'s default window: eight weeks, as the owner's chart
KPI_WEEKS_MAX = 26          # GET /ui/kpis: at most half a year of weeks


def kpi_view(r, t0, weeks):
    """One active KPI for the owner's read (GET /ui/kpis, spec 8.1): its fields, its state, its weeks (oldest first,
    each with its newest value and whether it counts) and its change marks, and its newest value. A read."""
    ws = kpi_weeks(r, t0, weeks)
    newest = read_row("SELECT value, at FROM kpi_points WHERE item=? ORDER BY at DESC LIMIT 1", (r["id"],))
    # a value older than two windows says nothing of now: the large value stays, and its colour goes (spec 6)
    fresh = newest and newest["at"] >= t0 - 2 * r["window_days"] * KPI_DAY
    return {"id": r["id"], "ref": iref(r["id"]), "agent": r["agent"], "name": r["name"], "words": r["words"],
            "direction": r["direction"], "number": r["number"], "unit": r["unit"] or "",
            "window_days": r["window_days"], "state": kpi_shown_state(r, newest["value"] if fresh else None),
            "state_since": r["state_since"],
            "setter": r["author"], "setter_role": shown_role(r["author"]), "created": r["created"],
            "weeks": [{"start": w["start"], "value": w["value"], "counts": w["counts"]} for w in ws],
            "marks": [{"at": at, "words": words} for at, words in kpi_marks(r, ws[0]["start"], t0, plain=True)],
            "value": newest["value"] if newest else None, "value_at": newest["at"] if newest else None,
            "value_counts": bool(newest)}


def history_kpis(a, days, start, before):
    """see_history(what="kpis") (spec 7.6): the parent's review of the KPIs of the agents that it reads, a lead its own
    and its team's and the fleet manager every agent's: each KPI's words and level, state, weekly values (the ones
    that do not count marked), change marks, link, how, the agent's part, and its setup, off-target and still-off
    tasks. It ranks no agent."""
    t0, weeks = now(), max(1, -(-days // 7))
    scope = a["scope"]
    rows = read_rows(f"SELECT * FROM standing WHERE kind='kpi' AND ended IS NULL AND agent IN "
                     f"({','.join('?' * len(scope))}) ORDER BY agent, id", tuple(scope)) if scope else []
    out = [f"KPIS of the last {weeks} weeks ({len(rows)}):"]
    for r in rows:
        level = f"{kpi_level(r)} over {r['window_days']} days"
        out.append(f"{iref(r['id'])} {name_and_role(r['agent'])}: {r['name']}. {full_stop(r['words'])} "
                   f"Level: {level}. State: {(r['kpi_state'] or 'no_data').replace('_', ' ')} since "
                   f"{item_day(r['state_since'] or r['created'])}.")
        out.append("  Weeks, oldest first: " + " | ".join(
            f"to {item_day(w['end'])}: " + ("no value" if w["value"] is None else kpi_value_text(r, w["value"])
                                            + ("" if w["judged"] else " (counts for nothing)"))
            for w in kpi_weeks(r, t0, weeks)))
        marks = kpi_marks(r, t0 - weeks * 7 * KPI_DAY, t0)
        out.append("  Changes: " + ("; ".join(f"{item_day(at)} {words}" for at, words in marks) or "none"))
        source = f"wake-up rule {r['check']}" if r["check"] else \
            f"the hub measure {kpi_measure(r)}" if kpi_measure(r) else None
        out.append(f"  Link: " + (f"{source}, since {item_day(r['linked_at'])}; how: {r['how']}"
                                  + (f"; the agent's part: {r['agent_part']}" if r["agent_part"] else "")
                                  if source else "none: no value counts until a check or a hub measure is linked"))
        steps = []
        for key, label in (("setup_task", "setup"), ("off_task", "off-target"), ("parent_task", "still-off")):
            if r[key]:
                row = read_row("SELECT state FROM tasks WHERE id=?", (r[key],))
                steps.append(f"{label} {tref(r[key])} ({row['state'] if row else 'gone'})")
        if r["parent_event"]:
            steps.append(f"still-off message M-{r['parent_event']}")
        out.append("  Tasks: " + (", ".join(steps) or "none"))
    out.append("It ranks no agent.")
    return out


def kpi_sweep(t0):
    """The hub's daily KPI pass (spec 6), from the tick: once a day by its own time in kv."""
    if t0 - float(kv_get("kpi_sweep_at") or 0) < KPI_DAY:
        return
    kv_set("kpi_sweep_at", t0)             # first: a pass that fails waits a day, and never runs at each tick
    with transaction():
        kpi_daily_rows(t0)


def kpi_daily_rows(t0):
    """Inside the hub's daily pass: each linked KPI with no value for two windows since its link or its newest value
    (spec 6) turns no_data, and its measuring agent gets one task "Measure <name> again" for that spell; when that
    agent is gone, in setup, has its Shell box off or is the parent itself, the parent gets the step "Name who
    measures <name>". One step for
    each spell, also for a KPI that never had a value that counts: kv kpi_spell:<id> holds the start of the last spell
    that had its step. A new value ends the spell."""
    in_transaction("kpi_daily_rows")
    for r in DB.execute("SELECT * FROM standing WHERE kind='kpi' AND ended IS NULL AND linked_at IS NOT NULL "
                        "ORDER BY id").fetchall():
        if kpi_measure(r):          # KPIs version 2 (4.3): the hub counts it; no check to measure again
            kpi_measure_rows(r, t0)
            continue
        last = DB.execute("SELECT MAX(at) at FROM kpi_points WHERE item=?", (r["id"],)).fetchone()["at"]
        since = max(last or 0, r["linked_at"])
        told = DB.execute("SELECT v FROM kv WHERE k=?", (f"kpi_spell:{r['id']}",)).fetchone()
        if t0 - since < 2 * r["window_days"] * KPI_DAY or (told and told["v"] == repr(since)):
            continue
        if r["kpi_state"] != "no_data":
            DB.execute("UPDATE standing SET kpi_state='no_data', state_since=? WHERE id=?", (t0, r["id"]))
        measuring = kpi_measuring_agent(r) if kpi_measurer_ok(r) else None
        why = (f"The check of wake-up rule {r['check']} gave it no value for {2 * r['window_days']} days: it prints no "
               f"line \"kpi {r['metric']} <value>\", or prints it after another line.")
        if measuring not in agents() or not agent_active(measuring) or measuring == kpi_parent(r["agent"]) or \
                shell_off(measuring):           # one whose Shell box is off writes no check
            step = kpi_name_who_rows(r, why, t0)
        else:
            step = kpi_step_rows(measuring, {
            "title": f"Measure {r['name']} again",
            "details": (f"{why} The KPI {iref(r['id'])} of {shown_role(r['agent'])}: {full_stop(r['words'])} Your "
                        f"check prints the line \"kpi {r['metric']} <value>\" first, after a line \"progress "
                        f"<number>\" when a target uses it too."),
            "done_when": (f"Your check prints the value of {r['name']} again, or your result says why the source no "
                          f"longer holds the data, and what {shown_role(r['agent'])}'s work must do for it to exist."),
            "why": f"The KPI {r['name']} has had no value for two windows."}, t0)
        if step:                    # the spell has its step: none again until a new spell; else the next pass tries
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (f"kpi_spell:{r['id']}", repr(since)))
    kpi_link_step_rows(t0)


def kpi_link_step_rows(t0):
    """Inside the hub's daily pass: each active KPI with no link whose setup task finished and was accepted gives its
    parent one step "Link <name>" for that setup (kv kpi_link_step:<id> holds the setup task that had its step): the
    acceptance of a setup did not link its KPI before check_result refused it (kpi_setup_unlinked), and a checker
    that may not link it still accepts it. And each one whose setup ended with no check (kpi_dead_setups) gives its
    parent one step "Name who measures <name>"."""
    in_transaction("kpi_link_step_rows")
    if not setting("kpis"):
        return
    for r in kpi_unlinked_setups(accepted=True):
        told = DB.execute("SELECT v FROM kv WHERE k=?", (f"kpi_link_step:{r['id']}",)).fetchone()
        parent = kpi_parent(r["agent"])
        if (told and told["v"] == str(r["setup_task"])) or parent is None:
            continue
        step = kpi_step_rows(parent, {
            "title": f"Link {r['name']}",
            "details": (f"{tref(r['setup_task'])} built the check of the KPI {iref(r['id'])} of "
                        f"{name_and_role(r['agent'])}: {full_stop(r['words'])} Its result was accepted, but the KPI was "
                        f"never linked, so it gets no value. Read the check that it saved, then link it: "
                        f"{kpi_setup_call(r, kpi_setup_rules(r['setup_task']))}."),
            "done_when": (f"{r['name']} is linked with set_kpi, or a new setup is open (set_kpi with measured_by), or "
                          f"the KPI ended with end_standing and why."),
            "why": f"The KPI {r['name']} gets no value: its accepted setup was never linked."}, t0)
        if step:
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (f"kpi_link_step:{r['id']}", str(r["setup_task"])))
    # a setup that ended with no check, a day after its end (its parent may already act on its result): the step "Name
    # who measures <name>", which frees the measurer and the link for the parent while its task is open (kpi_locks);
    # kv kpi_resetup_step:<id> holds the setup task that had its step
    for r in kpi_dead_setups(before=t0 - KPI_DAY):
        told = DB.execute("SELECT v FROM kv WHERE k=?", (f"kpi_resetup_step:{r['id']}",)).fetchone()
        if (told and told["v"] == str(r["setup_task"])) or kpi_parent(r["agent"]) is None:
            continue
        said = " ".join(str(r["setup_what"] or "").split())
        step = kpi_name_who_rows(r, f"{tref(r['setup_task'])}, the setup of this KPI, {kpi_setup_ended(r)}, so the KPI "
                                    f"gets no value" + (f" (its result: {clip(said, 240)})" if said else "") + ".", t0)
        if step:
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (f"kpi_resetup_step:{r['id']}", str(r["setup_task"])))


def session_task(agent, a):
    """The task of the calling session, or None in the fleet manager's standing session."""
    if role_of(agent) == "manager" or a.get("task_id") in (None, ""):
        return None
    return parse_task(a["task_id"])


def standing_names_same(r, only_for):
    """True when item `r` is for these agents already (only_for, as item_agents gives it). By the names and not by whom
    they reach now: each agent by name is not the whole team, whose item steers one that joins later too, and a name
    that left the team can come back to it."""
    has, given = standing_names(r), standing_names({"only_for": only_for})
    return (has is None) == (given is None) and set(has or ()) == set(given or ())


def standing_names_change(agent, task, r, only_for, source, a, tool):
    """Active team item `r` of `agent` is for other agents from now on: only_for, as item_agents gives it. One write,
    with no end and no new item, so an agent that stays reads nothing: an end and a second keep told it that a hold had
    ended, until it read the new item (the review of 24 December 2026). For each agent that comes in it is a new item,
    and for each one that it lets go it is an end, and the one can_wait of the call `a` of `tool` counts for both
    (standing_can_wait). So it goes as an end does (t_end_standing): what a person gave, or asks for now, never waits,
    and the owner reads a line about a person's item, that of an end where it lets an agent go, else that of a new
    item. source: who asks, and the message that the call names, or None. The item keeps its words, its author and its
    message. Returns the end of the tool's answer."""
    item, (asked_by, ref) = r["id"], source
    own = r["author_kind"] != "person" and not str(asked_by).startswith("P-")
    can_wait, how = standing_can_wait(agent, a, tool, r, own, task)
    stands, t0 = dict(r, only_for=only_for), now()

    def named(names):
        return ", ".join("you" if n == agent else shown_role(n) for n in names)
    with transaction():
        before, after = standing_reach(r), standing_reach(stands)
        new, gone = [n for n in after if n not in before], [n for n in before if n not in after]
        DB.execute("UPDATE standing SET only_for=? WHERE id=?", (only_for, item))
        history_rewrite("standing", item, iref(item))       # the history holds the item as it reads now (L5)
        line = standing_said(r, agent, asked_by, "it is for " + ", ".join(
            shown_role(n) for n in standing_names(stands)) + " now") if gone else standing_said(stands) if new else None
        if line:
            DB.execute("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) VALUES(?,?,?,?,NULL)",
                       (line, f"standing {iref(item)} of {agent}", t0, manager_name()))
        standing_news_rows(stands, "new", agent, task, t0, can_wait=can_wait, names=new)
        standing_news_rows(stands, "left", agent, task, t0, can_wait=can_wait, names=gone)
        was, now_for = (", ".join(standing_names(x)) if x["only_for"] is not None else "the whole team"
                        for x in (r, stands))
        log_row(agent, f"{iref(item)} is for {now_for} now, as {asked_by} asked{f' in {ref}' if ref else ''}; it was "
                       f"for {was}")
    standing_seen_here(agent, task, item)
    return (f"It is for {'your whole team' if only_for is None else named(standing_names(stands))} now"
            + (f", new for {named(new)}" if new else "") + (f", no more for {named(gone)}" if gone else "")
            + (f": each other running session of theirs is told{how or ' at once'}." if new or gone else ".")
            + " Nothing changed for anybody else." + (" The owner reads one line about it." if line else "")
            + standing_crowded(agent, new))


def standing_keep(agent, task, fields, a, tool):
    """The new item, or the one of the same kind, scope and words that already stands: keeping a wish twice keeps it
    once. One that stands for other agents (item_agents) is not kept beside it, because an agent that both name would
    read it twice: the call changes the agents that the one item is for (standing_names_change). A call that names no
    agents never does that, so one that forgot them cannot wake a whole team; nor does a new target, which can differ
    in its number or its date, so set_target changes them by its id. Nor does a call whose words are the item's but for
    upper and lower case or the quotes: they can name another thing ("branch Release", "branch release"), and the
    agents of the one hold would lose it to the other. While people.apart is on (b5-privacy.md, R3), an
    item that a person gave steers only that person's sessions, so the same wish of anybody else is kept beside it,
    and a session that a person's words drive changes the agents of no item but that person's.
    `a`: the call of `tool` that keeps the item, which says if its news can wait (standing_can_wait)."""
    new, own, wide = dict(fields, agent=agent), fields["author_kind"] != "person", fields["scope"] == "team"
    author, apart, driven = (fields["author_kind"], fields["author"]), people_apart(), apart_person(agent) is not None
    stand = read_rows("SELECT * FROM standing WHERE agent=? AND kind=? AND scope=? AND ended IS NULL ORDER BY id",
                      (agent, fields["kind"], fields["scope"]))
    # the one with the very same words first, and of these the writer's own
    for r in sorted(stand, key=lambda r: (r["words"] != fields["words"], (r["author_kind"], r["author"]) != author)):
        if plain_words(r["words"]) == plain_words(fields["words"]):
            other = (r["author_kind"], r["author"]) != author
            if other and apart and r["author_kind"] == "person":
                continue
            if not standing_names_same(r, fields["only_for"]):
                if other and driven:
                    continue
                said = f"{iref(r['id'])} already says this{standing_for(r, agent)}"
                if fields["kind"] == "target":
                    raise ToolError(f"{said}, so nothing was kept. To change the agents that it is for, call "
                                    f"set_target with id=\"{iref(r['id'])}\" and agents: each agent that it is for "
                                    f"from now on, or [\"{WHOLE_TEAM}\"].")
                if r["words"] != fields["words"]:
                    raise ToolError(f"{said}, but with other upper and lower case or quotes, so nothing changed. It "
                                    f"reads: \"{r['words']}\" To change the agents that it is for, give exactly these "
                                    f"words, and the agents. To keep another item beside it, change more in its words "
                                    f"than case and quotes.")
                if a.get("agents") in (None, "", []):
                    raise ToolError(f"{said}, and this call names no agents, so nothing changed. Name in agents each "
                                    f"agent that it is for from now on, or give agents=[\"{WHOLE_TEAM}\"].")
                # its first words are the ones by which a person's removal finds the call (removed_standing_rows)
                return f"{iref(r['id'])} already says this. " + standing_names_change(
                    agent, task, r, fields["only_for"], (fields["author"], item_source(fields)), a, tool)
            said = standing_news_now(agent, a, dict(new, id=r["id"]))
            return f"{iref(r['id'])} already says this, and it stands. {said or 'Nothing changed.'}"
    t0 = now()
    with transaction():
        can_wait, how = standing_can_wait(agent, a, tool, new, own, task)
        item = standing_new_rows(agent, fields, task, t0, can_wait)
    standing_seen_here(agent, task, item)
    end = ", can_wait=false" if own and can_wait_said(a) is False else \
        ", can_wait=..." if own and (wide or standing_alone(agent, new, a)) else ""
    reach, named = standing_reach(new), new["only_for"] is not None
    team, mine = [n for n in reach if n != agent], agent in reach
    whose = f"the work of {', '.join(shown_role(n) for n in team) if named else 'your team'}"
    steers = "your work from now on" + (f", and {whose}" if team else "") if mine else f"{whose} from now on, not yours"
    gets = "every new session starts with it, and every other running session gets it" if mine else \
        "every new session of theirs starts with it, and every running one gets it"
    return (f"Kept as {iref(item)}. It steers {steers}: {gets} as a message{how}."
            + (" The owner reads one line about it." if fields["author_kind"] == "person" else "")
            + (f" End it here with end_standing(id=\"{iref(item)}\", why=..., asked_by=\"M-<n>\") when the owner asks "
               f"in a message to you." if chat_context(agent) else      # a chat ends one on the owner's word alone
               f" End it with end_standing(id=\"{iref(item)}\", why=...{end}) "
               "when its author, a person whose role allows it or the owner asks"
               + (", when it is reached" if fields["kind"] == "target" else "")
               + ", or when you wrote it whole into the place that its work reads, with that place in why.")
            + (("" if chat_context(agent) else " You read it with see_standing: your own starts do not hold it.")
               if not mine else
               f" It now reaches {len(team)} agent{'s' if len(team) != 1 else ''}: "
               f"{', '.join(shown_role(n) for n in team)}. An item for fewer of them names them in agents."
               if team and not named else "")
            + standing_crowded(agent, reach))


def standing_asked(agent, a, field):
    """(conversation, person) for keep_instruction or end_standing in a session of an agent whose Shell box is off
    (SHELL_OFF_ASKED_TOOLS): its own task must be one that a colleague's question opened (staff_question), and `field`
    must name a message of that colleague in that same conversation. So what it keeps or ends is that person's own
    wish, in their own words (standing_source checks the words), and never its own item. A ToolError otherwise."""
    context = getattr(CALL, "context", None)
    task = int(str(context[1])[2:]) if context and len(context) == 3 and TASK_CONTEXT.fullmatch(str(context[1])) \
        else None
    conv, person = staff_question(task)
    if conv is None or question_record(task):      # a task that reads a record keeps no wish (shell_tools)
        raise ToolError("Your Shell box is off: only a task that a colleague's question opened, and that reads no "
                        "record, keeps or ends a lasting wish, and only that colleague's own.")
    m = SOURCE_REF.match(str(a.get(field) or ""))
    cond, args = narrowed_rows_sql("r", session_scope(agent))       # a narrowed pair's message decides nothing here
    if not m or m.group(1).upper() != "CM" or not q1(
            "SELECT 1 FROM conversation_messages r WHERE r.id=? AND r.conversation=? AND r.who='person'"
            + (f" AND {cond}" if cond else ""), (int(m.group(2)), conv["id"], *args)):
        raise ToolError(f"{field} names the message of {person['name']} that this comes from: CM-<number>, of the "
                        f"conversation C-{conv['id']} that opened this task.")
    return conv, person


def standing_own(agent, r):
    """True when the standing row r is an item of `agent`'s own, which it ends on its own word, in any session that
    has end_standing (RULES.md, "Your memory": "change them yourself, in a session that has the tool, and ask
    nobody"), its owner chat too: kept with no source, so also a colleague's wish that it keeps as its own. Not in the
    chat of an agent whose Shell box is off, which keeps only the owner's whole message and whose line ends the rest
    (shell_tools)."""
    return r is not None and r["author_kind"] == "agent" and r["author"] == agent and r["agent"] == agent and \
        not shell_off(agent)


def standing_chat(agent, a, field, item=None):
    """For keep_instruction or end_standing in an owner chat (CHAT_TOOLS): `field` must name a message of the owner's
    to this agent, M-<n>, or a ToolError. So a chat keeps only the owner's own wish, on the owner's word (the design
    "An agent keeps its own rules", decision 3), and never an item of its own: a chat's own words, or an agent's words
    in it, would steer each later session as a rule. Nor a person's message, the owner's words to another agent, a
    steer of a task, or an answer to a Needs-you item. standing_source then checks the hand that sent the message and
    the words: that whole message in the chat of an agent whose Shell box is off. An end of an item of the agent's own
    needs no such message (t_end_standing): `item`, the row that end_standing ends, gives the refusal its route.
    Returns the message's number and its text."""
    m = SOURCE_REF.match(str(a.get(field) or ""))
    said = q1("SELECT text FROM ui_requests WHERE event_id=? AND recipient=? AND kind='message'",
              (int(m.group(2)), agent)) if m and m.group(1).upper() == "M" else None
    if not said:
        raise ToolError(f"In your owner chat, {field} names the owner's message to you that this comes from: M-<n>, "
                        f"as read_messages gives it. "
                        + (f"A chat keeps no item of its own: for a rule that no such message gives, "
                           f"{chat_rule_route(agent)}" if field == "source" else
                           "Leave asked_by out to end an item of your own." if standing_own(agent, item) else
                           f"Your line ends it: tell {task_giver(agent)} with message_agent." if item is not None
                           and item["author_kind"] == "agent" else
                           f"{iref(item['id'])} is a wish of {person_name(item['author']) or 'a person'}'s: it ends "
                           f"on their message (asked_by CM-<n>), in your next task session or in their conversation "
                           f"with you." if item is not None and item["author_kind"] == "person" else
                           "An item of the owner's ends here only on the owner's message to you. When it is done, "
                           "your next task session ends it, which needs no message: ask the owner nothing."))
    return int(m.group(2)), said["text"] or ""


def t_keep_instruction(agent, a):
    chat = chat_context(agent)
    whole = chat and shell_off(agent)       # the owner's whole message as one item, or nothing (STANDING_WHOLE)
    if whole:                               # before item_words, whose size refusal would name no route
        n, said = standing_chat(agent, a, "source")
        if len(" ".join(said.split())) > STANDING_WORDS_MAX:
            raise ToolError(f"M-{n} has more than the {STANDING_WORDS_MAX:,} characters that an item holds. "
                            + STANDING_WHOLE.format(route=chat_wish_route(agent)))
    words = item_words(a.get("words"))
    # before item_scope, whose "nobody is in your team" would have a worker keep a wish for its whole team for itself
    if shell_off(agent) and str(a.get("scope") or "").strip().lower() == "team":
        raise ToolError(f"scope is agent: {'the owner' if chat else 'a colleague'}'s wish steers you, and " + (
                        "you cannot keep a wish for the whole team here: tell them so."
                        if apart_person(agent) is not None else         # B5: this session has no message_agent
                        f"a wish for the whole team goes with message_agent to {task_giver(agent)}, which gives you "
                        f"your tasks."))
    scope = item_scope(agent, a.get("scope"))
    only_for = item_agents(agent, scope, a.get("agents"))
    if chat:                        # a chat keeps the owner's own wish alone, before a colleague's question task
        task = None
        standing_chat(agent, a, "source")
    else:
        task = session_task(agent, a)
        if shell_off(agent):        # a colleague's question task alone has the tool (shell_tools)
            standing_asked(agent, a, "source")
    guard(agent, words)
    kind, author, conversation, message = standing_source(agent, a.get("source"), words, whole=whole)
    label = apart_person(agent)         # b5-privacy.md, R3: a person's wish keeps their label (standing_steers)
    if label is not None and (kind != "person" or author != f"P-{label}"):
        raise ToolError("In a session that a person's words drive, keep_instruction keeps only that person's own "
                        "wish: give the words of their message, and name it in source (CM-<number>).")
    words, = pattern_line(str(a["words"]))      # B-790: after standing_source, which compares them as they were sent
    return standing_keep(agent, task, {"scope": scope, "only_for": only_for, "kind": "instruction", "words": words,
                                       "author_kind": kind, "author": author, "conversation": conversation,
                                       "message": message}, a, "keep_instruction")


def t_set_target(agent, a):
    task = session_task(agent, a)
    if a.get("id") not in (None, ""):
        return target_update(agent, parse_item(a["id"]), a, task)
    if a.get("asked_by") not in (None, ""):
        raise ToolError("asked_by goes with id, for a change. A new target names its message in source.")
    measure, how = item_field(a.get("measure"), "measure"), item_field(a.get("how"), "how")
    number = item_value(a.get("number"), "number")
    due = parse_wake(a["due"], "due", within=None) if a.get("due") not in (None, "") else None
    scope = item_scope(agent, a.get("scope"))
    only_for = item_agents(agent, scope, a.get("agents"))
    check = target_check(agent, a.get("check"))
    progress = None if a.get("progress") in (None, "") else item_value(a["progress"], "progress")
    if check and progress is not None:
        raise ToolError("A target with a check takes its progress only from that check: leave progress out.")
    sourced = a.get("source") not in (None, "")
    if sourced and a.get("words") in (None, ""):
        raise ToolError("A target from a message gives words: its author's own words of it, as written there.")
    words = item_words(a["words"]) if a.get("words") not in (None, "") else None
    guard(agent, words or "", measure, how)
    kind, author, conversation, message = standing_source(agent, a.get("source"), words if sourced else None)
    words, measure, how = pattern_line(words and str(a["words"]), str(a["measure"]), str(a["how"]))     # B-790
    words = words or target_words(measure, number, due)
    return standing_keep(agent, task, {"scope": scope, "only_for": only_for, "kind": "target", "words": words,
                                       "measure": measure, "number": number, "due": due, "how": how, "check": check,
                                       "progress": progress, "author_kind": kind, "author": author,
                                       "conversation": conversation, "message": message}, a, "set_target")


def standing_change_said(old, new, asked_by):
    """The owner's one line about a change of what a target says, which `asked_by` asked for (target_update), as about
    a new item: only a person's ask gets one (standing_said), and None for any other. "Maria changed Customer
    Support's target (90% of tickets by 30 November): the number from 90 to 80." Each changed value whole."""
    if not str(asked_by).startswith("P-"):
        return None
    parts = []
    if new["words"] != old["words"]:
        parts.append(f"it now says: {new['words']}")
    if new["measure"] != old["measure"]:
        parts.append(f"it now measures: {new['measure']}")
    if new["number"] != old["number"]:
        parts.append(f"the number from {item_number(old['number'])} to {item_number(new['number'])}")
    if new["due"] != old["due"]:
        parts.append(f"the date from {item_day(old['due']) if old['due'] else 'none'} to {item_day(new['due'])}")
    if new["how"] != old["how"]:
        parts.append(f"how it is measured now: {new['how']}")
    if new["check"] != old["check"]:
        parts.append("its progress now comes from a check")
    return (f"{standing_who(asked_by)} changed {shown_role(new['agent'])}'s target ({clip(old['words'], 120)}): "
            + full_stop("; ".join(parts)))


def target_update(agent, item, a, task):
    """set_target with id: new values of one of the agent's own active targets, or, in a call of its own, the agents
    that a team's target is for from now on (standing_names_change). Its scope stays as it was kept, and a new progress
    is the agent's own report of it. The agent's own target changes freely. What a target that somebody
    else gave says -- its words, measure, number, date, how and check -- changes only on a message that asks for it,
    named in asked_by (AUTONOMY.md P3), and the owner reads a line about a change that a person asked for, as about a
    new item that a person gave (standing_change_said). New words with asked_by are part of that message, which then
    is the item's source. Every other running session that the target steers gets it as it reads now, at once or, with
    can_wait, with its next read or fleet call. The change of a target of the agent's own in a task session says
    which, while another session would hear of it (standing_can_wait); of any other, a team's too, it is told at once
    without the field."""
    r = read_row("SELECT * FROM standing WHERE id=? AND kind='target'", (item,))
    if not r:
        raise ToolError(f"There is no target {iref(item)}.")
    if r["agent"] != agent:
        raise ToolError(f"{iref(item)} is {r['agent']}'s target, not yours.")
    if r["ended"]:
        raise ToolError(f"{iref(item)} ended {ago(r['ended'])} ago. Keep a new one with set_target.")
    if a.get("scope") not in (None, ""):
        raise ToolError("A target keeps the scope it was kept with: end it with end_standing and keep a new one.")
    if a.get("source") not in (None, ""):
        raise ToolError("A target keeps the source it was kept with. Name the message that asks for this change in "
                        "asked_by.")
    if a.get("agents") not in (None, "", []):       # whom it is for, and nothing of what it says
        if any(a.get(k) not in (None, "") for k in (*TARGET_FIELDS, "progress")):
            raise ToolError("agents changes whom a target is for in a call of its own: id, agents and can_wait, with "
                            "asked_by when a message asks for it. Nothing changed.")
        only_for = item_agents(agent, r["scope"], a["agents"])
        if standing_names_same(r, only_for):
            return f"{iref(item)} already is for them. " + (standing_news_now(agent, a, r) or "Nothing changed.")
        kind, author, _, message = standing_source(agent, a.get("asked_by"))
        return f"{iref(item)} stands as: {r['words']} [{target_detail(r, now())}]. " + standing_names_change(
            agent, task, r, only_for, (author, f"{SOURCE_PREFIX[kind]}-{message}" if message else None), a,
            "set_target")
    given, change = [k for k in TARGET_FIELDS if a.get(k) not in (None, "")], {}
    if a.get("measure") not in (None, ""):
        change["measure"] = item_field(a["measure"], "measure")
    if a.get("how") not in (None, ""):
        change["how"] = item_field(a["how"], "how")
    if a.get("number") not in (None, ""):
        change["number"] = item_value(a["number"], "number")
    if a.get("due") not in (None, ""):
        change["due"] = parse_wake(a["due"], "due", within=None)
    if a.get("check") not in (None, ""):
        change["check"] = target_check(agent, a["check"])
    if a.get("words") not in (None, ""):
        change["words"] = item_words(a["words"])
    sent = {k: change[k] for k in ("words", "measure", "how") if k in change}       # for guard and standing_source
    guard(agent, *sent.values())
    change.update(zip(sent, pattern_line(*(str(a[k]) for k in sent))))      # B-790: before they meet the row
    change = {k: v for k, v in change.items() if v != r[k]}         # a value that it already has is no change
    own, asked = r["author"] == agent and not r["message"], a.get("asked_by") not in (None, "") and bool(change)
    if change and not own and not asked:
        raise ToolError(f"{iref(item)} is the target that {standing_who(r['author'], agent)} gave in "
                        f"{item_source(r)}: what it says changes only on a message that asks for it. Name that "
                        f"message in asked_by (M-12 or CM-41), and give its own words in words when the wish itself "
                        f"changes.")
    if own and "words" not in change and r["words"] == target_words(r["measure"], r["number"], r["due"]) and \
            {"measure", "number", "due"} & set(change):
        new = dict(r)
        new.update(change)
        change["words"] = sent["words"] = target_words(new["measure"], new["number"], new["due"])
    progress = None if a.get("progress") in (None, "") else item_value(a["progress"], "progress")
    if progress is not None and change.get("check", r["check"]):
        raise ToolError(f"{iref(item)} takes its progress only from its check: leave progress out.")
    if not change and progress is None:
        if given or can_wait_said(a) is False:
            return f"{iref(item)} already says this. " + (standing_news_now(agent, a, r) or "Nothing changed.")
        raise ToolError("Give what changes: measure, number, due, how, check, words or progress, or, in a call of its "
                        "own, agents.")
    guard(agent, *[str(v) for v in change.values()])
    source = None
    if asked:
        kind, author, conversation, message = standing_source(agent, a["asked_by"],
                                                              sent["words"] if "words" in change else None)
        source = (author, f"{SOURCE_PREFIX[kind]}-{message}")
        if "words" in change:           # the words are that message's now, so the item is its author's
            change.update(author_kind=kind, author=author, conversation=conversation, message=message)
    repeat = not change and (bool(given) or can_wait_said(a) is False)      # read before any write: it can refuse
    stands, can_wait, how, t0 = dict(r, **change), False, "", now()
    with transaction():
        if change:
            can_wait, how = standing_can_wait(agent, a, "set_target", stands, stands["author_kind"] != "person", task,
                                              team=False)
            DB.execute(f"UPDATE standing SET {', '.join(chr(34) + c + chr(34) + '=?' for c in change)} WHERE id=?",
                       (*change.values(), item))
            history_rewrite("standing", item, iref(item))      # the history holds the target as it reads now (L5)
        if progress is not None:
            record_progress(item, progress, agent)
        new = DB.execute("SELECT * FROM standing WHERE id=?", (item,)).fetchone()
        if change:
            said = standing_change_said(r, new, source[0]) if source else None
            if said:
                DB.execute("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) VALUES(?,?,?,?,NULL)",
                           (said, f"standing {iref(item)} of {agent}", t0, manager_name()))
            standing_news_rows(new, "changed", agent, task, t0, can_wait=can_wait)
            log_row(agent, f"changed {iref(item)}" + (f", as {source[0]} asked in {source[1]}" if source else ""))
    if change:
        standing_seen_here(agent, task, item)
    now_told = standing_news_now(agent, a, r) if repeat else ""      # a progress alone is no news, and no repeat
    return (f"{iref(item)} stands as: {new['words']} [{target_detail(new, t0)}]."
            + (f" Every other running session that it steers is told{how}." if change and how else "")
            + (f" {now_told}" if now_told else "")
            + (" The owner reads one line about the change." if source and source[0].startswith("P-") else ""))


def t_end_standing(agent, a):
    item = parse_item(a.get("id"))
    why = " ".join(str(a.get("why") or "").split())
    if not why or len(why) > STANDING_WHY_MAX:
        raise ToolError(f"why is 1 to {STANDING_WHY_MAX} characters: why it ends, which the owner reads.")
    r = read_row("SELECT * FROM standing WHERE id=?", (item,))
    if not r:
        raise ToolError(f"There is no standing item {iref(item)}.")
    label = apart_person(agent)         # b5-privacy.md, R3: the item of another label steers other sessions
    if label is not None and r["author"] != f"P-{label}":
        raise ToolError(f"{iref(item)} is not this person's own wish: in a session that a person's words drive, "
                        f"end_standing ends only their own wishes.")
    if r["kind"] == "kpi" and not r["ended"] and contact_session(agent):     # spec 7.4: no person's word ends one
        raise ToolError(f"{iref(item)} is a KPI: a session that a person's message drives does not end it.")
    # spec R3, 10, and KPIs version 2 (4.4): its parent ends it, and each agent above the parent
    if r["kind"] == "kpi" and not r["ended"] and kpi_rank(agent, r["agent"]) is None:
        parent = kpi_parent(r["agent"])
        raise ToolError(f"{name_and_role(parent)} ends your KPIs: propose it with message_agent."
                        if agent == r["agent"] else
                        f"{name_and_role(parent)} ends this KPI: ask it with message_agent.")
    if r["agent"] != agent and role_of(agent) != "manager" and r["kind"] != "kpi":
        # a holder whose Shell box is off ends none but a colleague's own wish (shell_tools): only the manager can
        raise ToolError(f"{iref(item)} is {r['agent']}'s: ask {manager_name()} to end it." if shell_off(r["agent"]) else
                        f"{iref(item)} is {r['agent']}'s: ask {r['agent']} to end it, or {manager_name()}.")
    if r["ended"]:
        return (f"{iref(item)} already ended {ago(r['ended'])} ago, as {standing_who(r['ended_by'], agent)} asked. "
                + (standing_news_now(agent, a, r) or "Nothing changed."))
    chat, kpi = chat_context(agent), r["kind"] == "kpi"
    said = None
    if kpi:                         # 4.4: the owner's own message to the agent or above it (in a chat: to the chat)
        if chat or a.get("asked_by") not in (None, ""):
            kpi_owner_said(agent, r["agent"], a.get("asked_by"))
            said = f"M-{SOURCE_REF.match(str(a['asked_by'])).group(2)}"
        refused = kpi_locked(agent, r, None, said)      # an end takes the highest rank of its fields
        if refused:
            raise ToolError(refused)
    elif chat and not (standing_own(agent, r) and a.get("asked_by") in (None, "")):
        # on the owner's own word, before the branch of a colleague's question task; an item of the agent's own ends
        # on its own word here as in a task session (the owner, 28 November 2026, of a chat that asked him for a yes
        # to end its own item I-173: "who is he talking to? why can't he update an answer??")
        standing_chat(agent, a, "asked_by", item=r)
    elif shell_off(agent):          # a colleague's question task alone has the tool (shell_tools)
        person = standing_asked(agent, a, "asked_by")[1]
        if r["author"] != f"P-{person['id']}":
            raise ToolError(f"{iref(item)} is not a wish of {person['name']}'s: this task ends only theirs.")
    guard(agent, why)
    why, unchecked = pattern_reason(str(a["why"]), pattern_line)        # B-790: the end stands, as forget does
    task = None if chat else session_task(agent, a)
    asked_by = ("owner" if said else agent) if kpi else \
        standing_source(agent, a.get("asked_by"), ending="own" if standing_own(agent, r) else True)[1] \
        if a.get("asked_by") not in (None, "") else agent
    named = SOURCE_REF.match(str(a.get("asked_by") or ""))      # checked above: the message that this end named
    own = r["author_kind"] != "person" and not kpi
    t0, reads = now(), save_provenance(agent)[1] if kpi else None    # it commits: before
    with transaction():
        can_wait, how = standing_can_wait(agent, a, "end_standing", r, own, task)
        standing_end_rows(r, agent, asked_by, why, t0, task,
                          f"{named.group(1).upper()}-{named.group(2)}" if named else None, can_wait)
        if kpi:
            kpi_change_row(item, agent, f"ended: {why}", t0, reads, None, said)
    standing_seen_here(agent, task, item)
    return (f"{iref(item)} ended" + (f", as {standing_who(asked_by, agent)} asked" if asked_by != agent else "")
            + f". New sessions no longer start with it, and every other running session it steered is told{how}"
            + (", and the owner reads one line about it." if r["author_kind"] == "person" else ".") + unchecked)


def t_see_standing(agent, a):
    t0, out = now(), []
    person = contact_session(agent)         # spec 7.4: what a person's words drive reads no KPI
    if role_of(agent) == "manager":
        rows = [r for r in read_rows("SELECT * FROM standing WHERE ended IS NULL ORDER BY agent, id")
                if not (person and r["kind"] == "kpi")]
        out.append(f"EVERY ACTIVE STANDING ITEM OF THE FLEET ({len(rows)}):")
        out += [f"  {r['agent']}: {standing_line(r, agent, t0)}" for r in rows] or ["  none"]
        out.append("You end any of them with end_standing when the owner asks (asked_by=\"M-<n>\"), and a KPI also "
                   "on your own word when the owner set none of its fields; its agent ends its "
                   "own. An item of an agent whose Shell box is off you end in its place when its author, a person whose "
                   "role allows it or the owner asks, or when you wrote it whole into the place that its work reads, "
                   "with that place in why: that agent ends only a colleague's own wish, when that colleague "
                   "asks it in their conversation.")
        return "\n".join(out)
    reader = steer_reader(lambda: session_person(agent))        # b5-privacy.md, R3: a person's items, theirs only
    rows = steering_items(agent, kpis=not person, reader=reader)
    apart = standing_apart(reader)      # and a target with no check and no progress, and no item of its team
    out.append(f"STANDING ITEMS THAT STEER YOU ({len(rows)}):")
    out += [f"  {standing_line(r, agent, t0, apart)}" for r in rows] or ["  none"]
    team = [] if apart else team_below(agent)
    away = standing_away(agent, reader)
    if away:
        out.append(f"YOUR ITEMS FOR OTHER AGENTS OF YOUR TEAM, WHICH DO NOT STEER YOU ({len(away)}):")
        out += [f"  {line}" for line in away]
    if team:
        held = [r for r in read_rows(f"SELECT * FROM standing WHERE ended IS NULL AND agent IN "
                                     f"({','.join('?' * len(team))}) ORDER BY agent, id", tuple(team))
                if not (person and r["kind"] == "kpi") and standing_steers(r, reader)]
        out.append(f"ITEMS THAT THE AGENTS OF YOUR TEAM HOLD ({len(held)}):")
        out += [f"  {r['agent']}: {standing_line(r, r['agent'], t0)}" for r in held] or ["  none"]
    out.append("A lasting wish (\"from now on ...\", \"reach ... by ...\") of yours, the owner's, a person's or another "
               "agent's is kept with keep_instruction or set_target, naming its message as source. End one of yours "
               "with end_standing when its author, a person whose role allows it or the owner asks, when a target "
               "is reached, or when you wrote it whole into the place that its work reads, with that place in why.")
    return "\n".join(out)


def standing_view(r):
    """One item for the owner's reads (GET /ui/standing)."""
    view = {k: r[k] for k in ("id", "agent", "scope", "kind", "words", "measure", "number", "due", "how", "check",
                              "progress", "author_kind", "author", "conversation", "message", "created", "ended",
                              "ended_by", "ended_why")}
    view.update(ref=iref(r["id"]), source=item_source(r),
                author_name=person_name(r["author"]) if r["author_kind"] == "person" else None,
                steers=standing_reach(r))
    return view


# ---- hub measures (~/dev/founderizer-plans/agent-kpis-v2/plan.md 4.3 and 4.8)
#
# A KPI whose source is hub:<measure> takes its value from the hub's own records, with no check and no measuring
# agent. HUB_MEASURES[name](agent, end, window_days, lag=True, t0=None) is the value for the window
# (end - window_days days, end], or None: lag=True the judged value, None until the measure's lag (HUB_MEASURE_LAGS)
# has passed after end; lag=False the value so far, from what happened by t0 (now() by default). Each is a read that
# commits nothing (read_rows), safe inside a transaction and outside one. A window with no work has no value.

HUB_MEASURE_MIN = 5          # tickets: a window with fewer has no value (4.3)
REPORTS_BACK_DAYS = 14       # reports_came_back: the days after a fix in which a ticket can come back


def hub_measure_reports_came_back(agent, end, window_days, lag=True, t0=None):
    """"Defects that come back" (4.3): of the tickets reported to `agent`'s duties in the window, covered or not, the
    share in percent that came back. A ticket is its reporting duty and its key; its first report is its oldest in the
    window. It came back when a later typed report of the same reporting duty and ticket, to any duty, was created
    after the first report's cover or its case's close and at most REPORTS_BACK_DAYS after it, or when the first
    report is still open (neither covered nor its case closed) REPORTS_BACK_DAYS after the window's end. So `covers`
    cannot move it, a case left open cannot hide a repeat, and a late close gives a repeat the same days as an early
    one (a reviewer's finding of 22 November 2026: a repeat counted only up to the window's end plus the days, so a
    close just before then hid each repeat). The value is final when the last close that can count has had its days:
    2 * REPORTS_BACK_DAYS after the window's end. None below HUB_MEASURE_MIN tickets."""
    t0 = now() if t0 is None else t0
    days = REPORTS_BACK_DAYS * KPI_DAY
    back, final = end + days, end + 2 * days
    if lag and t0 < final:
        return None
    start, seen = end - window_days * KPI_DAY, min(final, t0)      # seen: what has happened, as far as it counts
    first = {}
    for r in read_rows("SELECT r.id, r.from_duty, r.ticket, r.created, r.covered, c.closed FROM duty_reports r JOIN "
                       "responsibilities d ON d.id=r.to_duty LEFT JOIN duty_cases c ON c.id=r.duty_case WHERE "
                       "d.agent=? AND r.created>? AND r.created<=? ORDER BY r.created, r.id",
                       (agent, start, min(end, t0))):
        first.setdefault((r["from_duty"], r["ticket"]), r)
    if len(first) < HUB_MEASURE_MIN:
        return None
    duties = sorted({duty for duty, _ in first})
    later = collections.defaultdict(list)
    for r in read_rows(f"SELECT id, from_duty, ticket, created FROM duty_reports WHERE created>? AND created<=? AND "
                       f"from_duty IN ({','.join('?' * len(duties))})", (start, seen, *duties)):
        later[(r["from_duty"], r["ticket"])].append(r)
    came = 0
    for key, r in first.items():
        ends = [x for x in (r["covered"], r["closed"]) if x is not None]
        ended = min(ends) if ends else None
        if t0 >= back and (ended is None or ended > back):
            came += 1
        elif ended is not None and ended <= seen and any(
                x["id"] != r["id"] and x["created"] >= r["created"] and ended < x["created"] <= ended + days
                for x in later[key]):
            came += 1
    return 100.0 * came / len(first)


HUB_MEASURES = {"reports_came_back": hub_measure_reports_came_back}
# the unit and the direction of each measure: a KPI of another cannot link, and a linked one cannot change to it
HUB_MEASURE_SHAPES = {"reports_came_back": ("%", "at_most")}


def hub_measure_wrong(name, unit, direction):
    """Why a KPI of this unit and direction cannot take the hub measure `name`, or None."""
    right_unit, right_direction = HUB_MEASURE_SHAPES.get(name) or (unit or "", direction)     # none: a later release's
    if (unit or "") != right_unit:
        return f"The hub measure {name} gives a value in {right_unit}, and this KPI's unit is {unit or 'a count'}."
    if direction != right_direction:
        return f"The hub measure {name} is better when it is lower, so its KPI's direction is {right_direction}."
    return None
HUB_MEASURE_LAGS = {"reports_came_back": 2 * REPORTS_BACK_DAYS * KPI_DAY}     # seconds after a window's end


def hub_measure_past(name, agent, window_days, t0, days=56):
    """A new KPI's past at once (4.2, 4.8): one (day, value, at) for each of the last `days` days, oldest first, that
    has a value: the measure's value so far for the window that ends at that day's end, and at t0 for today. `at` is
    that end, the day's last second, so item_day(at) is the day: the fleet's KPI day, as kpi_points keeps it (UTC
    unless team.json "goals" sets a time zone). A read."""
    measure, zone = HUB_MEASURES[name], goal_settings()[2]
    today = datetime.datetime.fromtimestamp(t0, zone).date()
    out = []
    for n in range(days - 1, -1, -1):
        day = today - datetime.timedelta(days=n)
        end = t0 if n == 0 else datetime.datetime.combine(day + datetime.timedelta(days=1), datetime.time(0),
                                                          zone).timestamp() - 1
        value = measure(agent, end, window_days, lag=False, t0=t0)
        if value is not None:
            out.append((day.isoformat(), value, end))
    return out


# ---------------------------------------------------------------- reporting up, history and circles
#
# An agent had one upward verb, and it cost the task: ask_my_requester sets state='input-required' and tells the
# session to stop. So an agent that was not blocked but had something worth saying had to block itself to say it, and
# said nothing. report_up is the verb that costs nothing: it changes no state, it counts as a step (activity), and it
# normally goes one level up to tasks.requester. Proposals and harness reports go directly to the fleet manager.
# Severity changes how a report is delivered and never who gets it. A worker still cannot reach the owner.

REPORT_KINDS = {
    "outside_task": "something this agent found that its own task does not cover",
    "someone_elses_duty": "an event that belongs to a duty that another agent holds",
    "lesson_for_others": "a fact that other agents need, which belongs in a knowledge file or in the product's "
                         "repository",
    "capacity": "what the work needs and the fleet does not have",
    "risk": "something that can go wrong, and what it would cost",
    "harness": "tool, rule, token or runtime snag that held up work (manager, no wake)",
    # AUTONOMY.md P3: it goes to the fleet manager's weekly list for the owner, whoever gave the task
    "proposal": "an improvement that needs the owner -- new money, or a change of how the fleet works -- with its "
                "evidence, its cost and how to undo it",
}
# The report history stream otherwise copies the free text into both agents' search indexes.
HISTORY_BY_NAME["report"].where = "r.kind <> 'harness'"
REPORT_SEVERITY = ("note", "soon", "now")
REPORT_DECISIONS = {
    "task": "it becomes work: name the task you made for it",
    "duty": "it belongs to a duty, and the duty's holder takes it",
    "goal": "it belongs to a goal, and the goal carries it",
    "noted": "read and kept, and nothing is done about it now",
    "wrong": "it was not right, and the sender reads that it was judged wrong",
}
REPORT_TEXT_MAX = 2000
REPORT_NOTE_MAX = 500
REPORT_ABOUT_MAX = 120
REPORT_COLLAPSE_CHARS = 120     # of the text, for the collapse key
REPORT_SHOWN = 12               # reports of one list
REPORT_FEEDBACK_SHOWN = 3       # decisions on its own reports that one task start shows, the oldest not shown first
UP_REF = re.compile(r"(?i)^\s*UP-?([1-9][0-9]{0,17})\s*$")


def upref(n):
    return f"UP-{n}"


def parse_report(value):
    m = UP_REF.match(str(value or ""))
    if not m:
        raise ToolError(f"'{value}' is not a report id. Use the form UP-7.")
    return int(m.group(1))


def report_live(about):
    """What `about` names that the hub can confirm is live right now, or None. Every sender has an incentive to call
    its own finding urgent, and no wording fixes that: the hub prices "now" instead, and this is the price. An open
    task, an open duty case, a goal that is not closed, an active duty or an agent at its usage limit is live; a
    sentence, a product name or a guess is not."""
    name = str(about or "").strip()
    if not name:
        return None
    m = re.match(r"(?i)^\s*(?:R-([1-9][0-9]*)/)?C-([1-9][0-9]*)\s*$", name)
    if m:
        c = q1("SELECT * FROM duty_cases WHERE id=? AND state='open'", (int(m.group(2)),))
        return f"{cref(c)} is open" if c else None
    m = re.match(r"(?i)^\s*T-?([1-9][0-9]*)\s*$", name)
    if m:
        t = q1(f"SELECT id FROM tasks WHERE id=? AND {OPEN_TASK}", (int(m.group(1)),))
        return f"{tref(t['id'])} is open" if t else None
    m = re.match(r"(?i)^\s*G-?([1-9][0-9]*)\s*$", name)
    if m:
        g = q1("SELECT id, state FROM goals WHERE id=? AND state IN ('active','paused')", (int(m.group(1)),))
        return f"{gref(g['id'])} is {g['state']}" if g else None
    m = re.match(r"(?i)^\s*R-?([1-9][0-9]*)\s*$", name)
    if m:
        r = q1("SELECT id FROM responsibilities WHERE id=? AND state='active'", (int(m.group(1)),))
        return f"{rref(r['id'])} is active" if r else None
    if name in agents() and active_limit(name):
        return f"{name} is at its usage limit"
    return None


def report_price(agent, severity, about, t0):
    """(the severity the hub delivers, why it is not the one that was asked for). note and soon emit nothing and wait
    to be read; only now reaches the receiver at once, so only now is priced."""
    if severity != "now":
        return severity, None
    live = report_live(about)
    if not live:
        return "soon", ("about names nothing the hub can confirm is live, so this went in as soon. Name an open task, "
                        "an open case, a goal, an active duty or an agent at its limit to reach it at once.")
    return "now", None


def report_head(to_agent, kind, about, text, t0, tid=None):
    """The open report this one says the same thing as, or None. The key is the receiver, the kind, what it is about
    and the first REPORT_COLLAPSE_CHARS characters of the text, while the first one is undecided (plan C10, with no
    window of days): three agents that find one broken thing are one line for the receiver, and still three rows, so
    each of them reads the one answer back itself. While people.apart is on the key holds the person whose words
    drive the reporting task `tid` too (apart_task_person): a report of a person's task says the same as no report of
    another label's, whose decision and note would come back to it (b5-privacy.md, R3)."""
    head, label = clip(text, REPORT_COLLAPSE_CHARS).lower(), apart_task_person(tid)
    for r in q("SELECT * FROM reports WHERE to_agent=? AND kind=? AND decided IS NULL AND collapsed_into IS NULL "
               "ORDER BY id", (to_agent, kind)):
        if (r["about"] or "") == (about or "") and clip(r["text"], REPORT_COLLAPSE_CHARS).lower() == head and \
                apart_task_person(r["from_task"]) == label:
            return r
    return None


def report_line(r):
    """One report for the eyes of the one who must decide it."""
    said = ", ".join(sorted({x["from_agent"] for x in
                             q("SELECT from_agent FROM reports WHERE collapsed_into=?", (r["id"],))} |
                            {r["from_agent"]}))
    return (f"  {upref(r['id'])} [{r['kind']}] from {said}"
            + (f" on {tref(r['from_task'])}" if r["from_task"] else "")
            + (f", about {r['about']}" if r["about"] else "")
            + (f", said by {r['repeats'] + 1} of them" if r["repeats"] else "")
            # the hub's own finding is read whole: its options are what the manager takes to the owner (settings_check)
            + f", {ago(r['created'])} ago: "
            + clip(r["text"], REPORT_TEXT_MAX if r["from_agent"] == HUB_REPORTER else 300)
            # a server that it names and that the door holds: the hold, which the one who decides may have set itself.
            # Not on a proposal, whose list the owner's board shows too.
            + "".join(f" [hub] {note}" for note in (named_hold_notes(f"{r['about'] or ''} {r['text']}")
                                                    if r["kind"] != "proposal" else []))
            + "".join(f" {mark.rstrip()}" for mark in [line_mark(r["from_task"])[0]] if mark))     # R6


def open_reports(to_agent=None, kinds=True):
    """Open reports, oldest first. With kinds=False the sweep skips lessons and harness reports, which need no
    decision, and proposals, which wait for the manager's weekly list. All remain visible and can be decided."""
    where = "decided IS NULL AND collapsed_into IS NULL"
    args = []
    if to_agent:
        where += " AND to_agent=?"
        args.append(to_agent)
    if not kinds:
        where += " AND kind NOT IN ('lesson_for_others','proposal','harness')"
    return q(f"SELECT * FROM reports WHERE {where} ORDER BY id", tuple(args))


# The end of a report's line in a session whose label is a person's, while people.apart is on (t_report_up)
REPORT_LINE_DECIDES = " -- Your line decides it, not this session: go on with your task."


def apart_reader(agent, task, person=None):
    """True when a line for `agent` about task `task` is filed under a task of `agent`'s own whose label is a person's
    while people.apart is on (filed_about, apart_task_person): that person's own session reads it. With `person`, only
    a session of that person counts: a link from before the switch can file a part of Luis's work under a session of
    Ana's (Door's reader A, NIT 1 of the second read of the manager's follow-up). False for the manager, and for an
    agent with no subtasks, whose line about a person's task lands in no session of that person. read_row only."""
    filed = filed_about(agent, "say", task)[0] if task else None
    row = read_row("SELECT owner FROM tasks WHERE id=?", (filed,)) if filed else None
    held = apart_task_person(filed) if row and row["owner"] == agent else None
    return held is not None and (person is None or held == person)


def report_for_manager(r):
    """True when a report sent to a lead can no longer be decided by that lead, so that the manager decides it.

    A lead decides its subtasks' reports in the session of their parent task, and in no other (decide_report). Once
    that task has ended -- the lead delivered it, or its requester canceled it -- no such session will come, and an
    agent that is no longer a lead holds no decide_report at all. Such a report used to wait for ever: the manager
    was refused it as another agent's, the lead was refused it in its next task, and the owner's screen asked him to
    have it decided. The manager is the authority over the whole fleet, so it is the one left to decide it. A lead
    that lost its authority over the agent that reported cannot decide either (lead_left, the owner, 29 October
    2026), and the same rule hands its questions, permission prompts and results to the manager. A worker that gave
    its peer a part of its task decides that part's reports as a lead does (peer tasks, the owner, 19 November 2026).
    While people.apart is on, the manager decides at once each report whose line a person's own session of the lead
    reads (apart_reader): that session decides none. read_row only."""
    if r["to_agent"] == manager_name():
        return False
    sub = read_row("SELECT * FROM tasks WHERE id=?", (r["from_task"],)) if r["from_task"] else None
    if role_of(r["to_agent"]) != "lead" and not (sub and sub["peer"]):
        return True
    # b5-privacy.md, R3: while people.apart is on, the session of a task whose label is a person's decides no report
    # (APART_REPORT), and the line of a report filed under it says that the line decides it (REPORT_LINE_DECIDES):
    # the manager decides it at once, and not only when that task ends
    if sub is not None and apart_reader(r["to_agent"], sub["id"]):
        return True
    return sub is None or lead_left(r["to_agent"], sub)


def managers_reports():
    """The open reports that the manager decides: its own, and the ones their lead can no longer decide."""
    return [r for r in open_reports() if r["to_agent"] == manager_name() or report_for_manager(r)]


FEEDBACK_LOOK = 200         # the decisions that wait that one start of a person's task looks through (feedback_shown)


def feedback_shown(agent, task_id):
    """The decisions on reports of `agent` that the start of its task `task_id` shows (report_feedback) and marks shown
    (feedback_rows): the oldest REPORT_FEEDBACK_SHOWN. While people.apart is on, the start of a task that a person's
    words drive (task_person) shows only the decisions on reports of a task that that person may read (task_read_label,
    person_reads): a report of another label and its note wait for a session that may read them. A browser step (R7b)
    shows none, whatever the switch says: it reads strangers' pages. read_row only."""
    if browser_step(task_id):
        return []
    label = task_person(task_id) if people_apart() and task_id is not None else None
    if not is_person(label):
        return read_rows(FEEDBACK_ROWS, (agent, REPORT_FEEDBACK_SHOWN))
    out = []
    for r in read_rows(FEEDBACK_ROWS, (agent, FEEDBACK_LOOK)):     # a bounded read: the oldest that wait
        if r["from_task"] is not None and not apart_hides(label, r["from_task"], agent):
            out.append(r)
            if len(out) == REPORT_FEEDBACK_SHOWN:
                break
    return out


def report_feedback(agent, task_id=None):
    """The decisions on this agent's own reports, for the tail of its next task start. This is the only thing that
    stops an agent filing noise: a report judged wrong comes back to the one who wrote it. Each decision shows until
    it was shown once (plan C10, with no window of days), the oldest first. A read: feedback_rows marks them shown,
    in the transaction that writes the start. task_id: the task of that start (feedback_shown). A person's task gets
    the decision with no note: the one who decided knows what other people said (apart_task_person)."""
    rows = feedback_shown(agent, task_id)
    if not rows:
        return ""
    apart = apart_task_person(task_id) is not None
    # The next start is an event. Refer to a harness report by id and kind without copying its text there.
    said = "; ".join(f"{upref(r['id'])} ({'harness' if r['kind'] == 'harness' else clip(r['text'], 80)})"
                     + f" -> {r['decided_by']} says "
                     + ("it was wrong" if r["decision"] == "wrong" else r["decision"])
                     + (f": {clip(r['note'], 120)}" if r["note"] and not apart else "")
                     + (f" ({tref(r['became_task'])})" if r["became_task"] else "")
                     for r in rows)
    return f" What came of what you reported up: {said}."


FEEDBACK_ROWS = ("SELECT * FROM reports WHERE from_agent=? AND decided IS NOT NULL AND feedback_shown IS NULL "
                 "ORDER BY decided, id LIMIT ?")


def feedback_rows(agent, t0, task_id=None):
    """Inside the transaction that writes a start of task `task_id` of `agent`: the decisions that report_feedback put
    in it are shown, so the next start gives the ones after them."""
    in_transaction("feedback_rows")
    ids = [r["id"] for r in feedback_shown(agent, task_id)]
    if ids:
        DB.execute(f"UPDATE reports SET feedback_shown=? WHERE id IN ({','.join('?' * len(ids))})", (t0, *ids))


def t_report_up(agent, a):
    """Say something upward without stopping the task. It changes no state: the task keeps running, and this counts
    as a step."""
    tid = parse_task(a.get("task_id"))
    kind = str(a.get("kind") or "").strip().lower()
    text = str(a.get("text") or "").strip()
    about = str(a.get("about") or "").strip() or None
    severity = str(a.get("severity") or "note").strip().lower()
    # b5-privacy.md, R3: standing work that a person asks for goes up typed, from that person's session only
    label = apart_person(agent) if kind == STANDING_REQUEST else None
    if kind not in REPORT_KINDS and label is None:
        raise ToolError("kind must be one of " + "; ".join(f"{k} ({v})" for k, v in REPORT_KINDS.items()) + ".")
    if not text or len(text) > REPORT_TEXT_MAX:
        raise ToolError(f"text must be 1 to {REPORT_TEXT_MAX} characters: what you found, in your own words.")
    if label is not None:
        text, about = standing_request_text(agent, text, about, label), None
    if about and len(about) > REPORT_ABOUT_MAX:
        raise ToolError(f"about is at most {REPORT_ABOUT_MAX} characters.")
    if severity not in REPORT_SEVERITY:
        raise ToolError("severity must be note (it waits to be read), soon (the next thing your requester reads) or "
                        "now (it reaches your requester at once, and the hub lowers it unless about names something "
                        "it can confirm is live).")
    guard(agent, text, about or "")
    t = get_task(tid, owner=agent)
    if t["state"] in TERMINAL:
        raise ToolError(f"{tref(tid)} is already {t['state']}. A finished task reports nothing.")
    proposal = kind == "proposal"
    harness = kind == "harness"
    to = manager_name() if proposal or harness else t["requester"]
    command, stored = agent_write(agent, "report_up", a, {"task_id": tref(tid), "kind": kind, "text": text,
                                                          "about": about, "severity": severity})
    if harness:
        # call_tool records its private copy of the arguments after this returns, including on a replay.
        # Keep the free text only in reports. The request digest above still covers both fields.
        a.pop("text")
        a.pop("about", None)
    if stored:
        return stored["text"]
    t0 = now()
    if proposal:
        delivered = "note"
        lowered = None if severity == "note" else (f"a proposal waits for {to}'s weekly list for the owner, "
                                                   "so it went in as note.")
    elif harness and severity == "now":
        # An immediate event would copy the report text and ask the manager for a decision.
        delivered, lowered = "note", f"a harness report does not wake {to}, so it went in as note."
    else:
        delivered, lowered = report_price(agent, severity, about, t0)
    head = report_head(to, kind, about, text, t0, tid)
    # filed_under reads with q1, which commits, so it is read here and not inside the transaction below: a read that
    # commits there would commit the half-written report. event_rows says the same of every other emit on this path.
    filed = filed_under(to, "say", tid)
    # b5-privacy.md, R3: a session whose label is a person's decides no report (APART_REPORT), so the line that its own
    # session reads names no decide_report and no hold of the manager's: the manager decides it (report_for_manager).
    # Any other reader, the manager too, decides it as before.
    decides = not apart_reader(to, tid)
    with transaction():
        rid = DB.execute("INSERT INTO reports(from_agent,from_task,to_agent,kind,text,about,severity,delivered,"
                         "created,request_id,collapsed_into) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                         (agent, tid, to, kind, text, about, severity, delivered, t0, command[1],
                          head["id"] if head else None)).lastrowid
        if head:
            DB.execute("UPDATE reports SET repeats=repeats+1 WHERE id=?", (head["id"],))
        elif delivered == "now":
            mark, marked = line_mark(tid)          # b5-privacy.md, R6 (it reads with read_row only)
            event = DB.execute(EVENT, (to, "say", filed, mark +
                                       f"[hub] Report {upref(rid)} from {agent} on {tref(tid)} [{kind}]"
                                       + (f", about {about}" if about else "") + f": {text}"
                                       + ("".join(f" [hub] {note}"
                                                  for note in named_hold_notes(f"{about or ''} {text}"))
                                          if decides else "")
                                       + (" -- Decide it with "
                                          f"decide_report(report_id=\"{upref(rid)}\", decision=...): "
                                          + "; ".join(f"{k} ({v})" for k, v in REPORT_DECISIONS.items()) + "."
                                          if decides else REPORT_LINE_DECIDES),
                                       t0, json.dumps(marked))).lastrowid
            DB.execute("UPDATE reports SET event_id=? WHERE id=?", (event, rid))
        DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)", (t0, agent, f"reported {upref(rid)} up to {to}"))
        if proposal and not head:
            answer = f"{upref(rid)} is on {to}'s list of proposals, which it takes to the owner once a week."
        elif not head:
            answer = f"{upref(rid)} is with {to}."
        elif harness:
            answer = f"{upref(rid)} joined {upref(head['id'])} for {to}."
        else:
            answer = (f"{upref(rid)} says the same as {upref(head['id'])}, which {to} has not decided yet, so it is one "
                      f"line for {to} and your own answer comes back to you.")
        answer += f" {tref(tid)} is untouched: go on with it."
        if lowered:
            answer += f" You asked for now: {lowered}"
        if kind == "lesson_for_others":
            answer += (" A lesson that other agents need belongs in a knowledge file or in the product's own "
                       "repository, where every write is a commit the owner can revert. Write it yourself with "
                       f"write_knowledge if that file is one your profile lists; this is how {to} gets it to the "
                       "agent that holds it instead.")
        keep_command(command, {"text": answer}, t0)
    activity(tid, "report_up")          # a step, and not a change of state: that is the whole point
    return answer


def t_decide_report(agent, a):
    """The receiver decides one report, including an optional one, and the sender gets the answer."""
    rid = parse_report(a.get("report_id"))
    decision = str(a.get("decision") or "").strip().lower()
    note = str(a.get("note") or "").strip()
    r = q1("SELECT * FROM reports WHERE id=?", (rid,))
    if not r:
        raise ToolError(f"There is no report {upref(rid)}.")
    if r["to_agent"] != agent and not (agent == manager_name() and report_for_manager(r)):
        raise ToolError(f"{upref(rid)} was reported to {r['to_agent']}, not to you.")
    if agent != manager_name() and report_for_manager(r):
        # its task above ended, or the agent that reported is no longer its to act on (a team change): the manager
        # decides it now, as it takes that agent's questions, prompts and results (lead_left)
        raise ToolError(f"You can no longer act on what {upref(rid)} is about, so {manager_name()} decides it now.")
    if r["collapsed_into"]:
        raise ToolError(f"{upref(rid)} says the same as {upref(r['collapsed_into'])}. Decide that one: this one takes "
                        f"its decision with it.")
    parent = lead_task(agent)           # a lead decides the reports of this session's subtasks, as for every team tool
    if parent is not None and r["from_task"] and \
            (q1("SELECT parent FROM tasks WHERE id=?", (r["from_task"],)) or {"parent": None})["parent"] != parent:
        raise ToolError(f"{upref(rid)} came from {tref(r['from_task'])}, which is not a subtask of {tref(parent)}, "
                        f"the task of this session.")
    if r["decided"]:
        return (f"{upref(rid)} was already decided {ago(r['decided'])} ago by {r['decided_by']}: {r['decision']}"
                + (f" ({r['note']})" if r["note"] else "") + ". A decision is not made twice.")
    if decision not in REPORT_DECISIONS:
        raise ToolError("decision must be one of " + "; ".join(f"{k} ({v})" for k, v in REPORT_DECISIONS.items()) + ".")
    if len(note) > REPORT_NOTE_MAX:
        raise ToolError(f"note is at most {REPORT_NOTE_MAX} characters.")
    guard(agent, note)
    became = None
    if decision == "task":
        if a.get("became_task") in (None, "", 0, "0"):
            raise ToolError("A report that becomes work names the task: make it with create_task and give its id in "
                            "became_task. A report decided as a task with no task is the loop this tool is here to "
                            "end.")
        became = parse_task(a.get("became_task"))
        if not named_task(agent, became):       # a narrowed pair's task too (narrowed_from)
            raise ToolError(f"There is no task {tref(became)}.")
    if r["kind"] == "proposal" and decision == "goal":
        # AUTONOMY.md P3: only the owner's yes makes a proposal a goal, and the decision names that goal
        named = re.search(r"\bG-([1-9][0-9]*)\b", note)
        if not named or not q1("SELECT 1 FROM goals WHERE id=?", (int(named.group(1)),)):
            raise ToolError("A proposal becomes a goal only on the owner's yes: write that goal with update_goal and "
                            "name it in note, for example \"the owner said yes: G-4\". Decide a weak one yourself: "
                            "noted or wrong.")
    t0 = now()
    with transaction():
        for row in [r] + list(DB.execute("SELECT * FROM reports WHERE collapsed_into=?", (rid,)).fetchall()):
            DB.execute("UPDATE reports SET decided=?, decided_by=?, decision=?, note=?, became_task=? WHERE id=?",
                       (t0, agent, decision, note or None, became, row["id"]))
        DB.execute("INSERT INTO log(ts,agent,what) VALUES(?,?,?)", (t0, agent, f"decided {upref(rid)}: {decision}"))
    also = q1("SELECT COUNT(*) n FROM reports WHERE collapsed_into=?", (rid,))["n"]
    return (f"{upref(rid)} is decided: {decision}" + (f" ({note})" if note else "")
            + (f", {tref(became)}" if became else "") + ". "
            + (f"The {also} report(s) that say the same take this decision with it. " if also else "")
            + (f"{r['from_agent']} reads it at the start of its next task session." if r["from_agent"] != HUB_REPORTER
               else "The hub makes no new finding about these settings until they change."))


# ---------------------------------------------------------------- the settings check: a key, a shell and the web
#
# An agent that reads text from outside, holds a credential and has a shell is the case that the guide for self-hosted
# agents names ("Keep untrusted input away from powerful tools"): a web page can tell such an agent to send the key to
# another place, and its shell can do that. The grant is the authorization, so the hub refuses and stops nothing here.
# It finds an agent whose settings put the three together, and it puts one finding about it on the fleet manager's list
# of proposals for the owner, as the hub's own report (the owner's yes of 12 November 2026: "A check can find an agent
# that holds read keys, a shell and the web together, and put the finding in the manager's weekly list").
#
# One finding for each state, and no clock: the check runs where the settings change (apply_team) and at the hub's
# start. kv `settings_finding:<agent>` holds the settings that the last finding named and its report. The same
# settings make no second finding, while that report is open and after the manager decided it. Other settings of the
# three make a new finding, and the hub ends the old one itself when nobody decided it yet. A rename moves the mark
# (AGENT_KV), and a removal deletes it (remove_rows).

HUB_REPORTER = "hub"                    # the sender of the hub's own reports: no agent has it (RESERVED_AGENT_NAMES)
SETTINGS_KV = "settings_finding:"       # + the agent: {"keys", "boxes", "report"} of its last finding
SETTINGS_REQUEST = "settings:"          # the start of the request_id of each finding of this check
SETTINGS_BOXES = ("web", "browser")     # the Tools boxes that bring text from outside to an agent
SETTINGS_KEYS_NAMED = 8                 # key names in one finding, before the rest become a count: the finding of
                                        # an agent with the longest role and key names stays under REPORT_TEXT_MAX
SETTINGS_PLACED_NAMED = 2               # and the names of the keys that its sessions hold as a placeholder (key swap)
SETTINGS_FIT_NAMED = 3                  # and the names of the keys that an option fits, where it does not fit each key


def session_variables(agent):
    """[(reference, variable name)] of the API keys that a session of this agent gets as variables, sorted by name:
    its read grants (read_secrets), for an agent whose vault is its machine's broker and whose Shell box is on. The
    variable holds the key, or a placeholder on a server whose vault swaps that key (key_swaps). [] for each other
    agent: the helper asks for the values only where team.json says `"vault": "broker"` (fleet.vault_mode: "none",
    the old "file" and an entry that says nothing are no credential access), and a session of an agent whose Shell
    box is off gets no key, only its checks do (the helper's key read, support plan F1). A start text names the keys
    of a session from here too (holdings_parts, duty_toolbox), so it names no key that the session does not get."""
    if shell_off(agent) or (agents().get(agent) or {}).get("vault") != "broker":
        return []
    return read_secrets(agent)


def session_keys(agent):
    """The names of the API keys whose values the sessions of this agent hold, sorted; [] when they hold none. This is
    the one answer of the hub to "do this agent's sessions hold the value of a key", so a change of how a key reaches
    a session changes it here. Today: a variable of its sessions (session_variables), and not a key that the agent's
    server swaps by the owner's word (key_swaps, the key swap lane: such a session holds a placeholder, and the
    variable's name is still there, which test_key_swap.Fact holds). test_settings_check.Keys compares this answer
    with what the helper's and the hub's own code give."""
    return sorted({env for ref, env in session_variables(agent) if not key_swaps(agent, ref)})


def settings_junction(agent):
    """(the key names, the boxes) when the settings of this agent put the three together, else None: its sessions hold
    the value of a key (session_keys), it has a shell, and it has the web. For a worker or a lead with a Tools list,
    the web is one of SETTINGS_BOXES in that list. boxes is None where no box decides it: for an agent with no Tools
    list, which has the shell and the web tools of its runtime, and for a manager, whose sessions have both whatever
    its Tools boxes say, because nothing reads them (shell_off, fleet.settings_arg)."""
    keys = session_keys(agent)
    if not keys or shell_off(agent):        # the shell is one of the three by itself, whatever session_keys says later
        return None
    a = agents().get(agent) or {}
    can = a.get("can")
    if a.get("role") not in ("worker", "lead") or not isinstance(can, list):
        return keys, None
    boxes = [b for b in SETTINGS_BOXES if b in can]
    return (keys, boxes) if boxes else None


def settings_words(agent, keys, boxes):
    """The finding about one agent, for the manager's list of proposals: the agent by its name, the keys by name and
    never a value, the boxes, and the options, each with its cost and how to undo it. Each sentence is true of the
    agent's own case, and an option names only the keys that it fits. A use grant with call_api needs the https site
    of the key on its login (login_site). The key swap needs the rule of the key swap lane (key_swap) and a Linux
    server whose vault does not swap yet by the owner's word; a key that swaps already is no key of the case
    (session_keys). Root switches the key swap on for a whole server, so its cost counts the keys of the other
    agents there that swap with it.
    Where neither fits a key, the words say so, and the option is not there. Only a worker's or a
    lead's task start names its boxes, and only they take a browser task and have call_api, so the Tools boxes are
    an option for them alone. With Shell on the Web box removes no tool (fleet.settings_arg reads no box)."""
    who, a = shown_role(agent), agents().get(agent) or {}
    on = [b.capitalize() for b in boxes or ()]
    worker = a.get("role") in ("worker", "lead")
    tools = "Tools: Shell, " + ", ".join(on) if on else "it has no Tools list, so its sessions have both" if worker \
        else "its sessions have both, whatever its Tools boxes say"
    several, catalog = len(keys) > 1, logins()
    held = [(ref, env) for ref, env in read_secrets(agent) if env in keys]
    calls = sorted({env for ref, env in held if login_site((catalog.get(ref) or {}).get("site"))})
    off = sorted({env for ref, env in held if ((catalog.get(ref) or {}).get("table") or {}).get("on") is False})
    server = (team_read().get("servers") or {}).get(a.get("machine"))
    linux = isinstance(server, dict) and server.get("kind") == "linux"        # as the owner's command asks it
    swaps = sorted({env for ref, env in held if key_swap(agent, ref)}) if linux else []
    # the key swap lane: the keys that its sessions hold as a placeholder are no part of the case, and the words say
    # so, with their names where the finding still fits into one report
    placed = sorted({env for ref, env in read_secrets(agent) if key_swaps(agent, ref)})
    rest = "" if not placed else \
        (f" {len(placed)} more key{'s are' if len(placed) > 1 else ' is'} not in its sessions: the vault of its "
         f"server swaps {'them' if len(placed) > 1 else 'it'}, so a session holds a placeholder")
    caller = who if worker else "a worker or a lead that has a use grant of it"
    each, those = "each key" if several else "the key", "that key" if len(calls) == 1 else "those keys"
    # the key swap is in the sentence about the site only where a site can make a key swap: an option for it follows,
    # or no key of the case has a site
    need = "a use grant and the key swap need" if linux and (swaps or not calls) else "a use grant needs"

    def too(name, entry):
        """The keys of another agent that swap with this agent's: root switches the key swap on for a whole server,
        so each key there that can swap (key_swap), in the sessions of each agent there, swaps then. None for an
        agent of another server, and for an entry that cannot be read."""
        try:
            there = name != agent and isinstance(entry, dict) and entry.get("machine") == a.get("machine")
            return [ref for ref, _env in session_variables(name) if key_swap(name, ref)] if there else []
        except Exception:
            return []
    others = [found for found in (too(name, entry) for name, entry in agents().items()) if found] if swaps else []
    also = len({ref for found in others for ref in found})      # a key that two of them read is one key

    def words(rest, names, shown):
        """The finding with this sentence about the placeholders, with the names of the keys that an option fits
        (names) or their number, and with `shown` names of its keys before the rest become a count."""
        fits = "" if len(calls) == len(keys) else \
            (f" Nothing takes a key out of its sessions now: {need} the https site of the key on its login, and "
             + ("none of these logins names one." if several else "this login names none.")) if not calls else \
            (f" Only {named_few(calls, SETTINGS_FIT_NAMED) if names else f'{len(calls)} of these keys'} "
             f"{'fits' if len(calls) == 1 else 'fit'} the next "
             + ("two options" if swaps == calls else "option") + f": {need} the https site of the key on its login.")
        options = []
        if calls:
            options.append(f"Change the grant of {each if len(calls) == len(keys) else those} from read to use: the "
                           f"vault keeps the key, and {caller} calls the service with call_api. Cost: each command or "
                           f"saved check that reads the key from its variable fails until somebody changes it. To "
                           f"undo: give read again.")
        if swaps:
            target = each if len(swaps) == len(keys) else those if swaps == calls else \
                named_few(swaps, SETTINGS_FIT_NAMED) if names else f"{len(swaps)} of these keys"
            options.append(f"Switch the key swap on for its server {a.get('machine')} (WORKER-INSTALL.md says how): "
                           f"the vault then keeps {target} out of its sessions, and it puts the key into an HTTPS "
                           f"request to the key's site, in the key's own form. Cost: "
                           + (f"it also swaps {also} key{'s' if also > 1 else ''} of "
                              f"{'another agent' if len(others) == 1 else f'{len(others)} other agents'} of that "
                              f"server, and " if others else "")
                           + "a program that uses the key in another way fails. To undo: switch it off again.")
        if worker:
            step = f"Set {' and '.join(on)} off for {who}" if on else \
                f"Give {who} a Tools list with Shell on and Web off"
            costs = (["its start no longer tells it that it has the web"] if "Web" in on else []) + \
                (["it takes no browser task"] if "Browser" in on else [])
            undo = "set them on again" if len(on) > 1 else "set it on again" if on else "set Web on again"
            web = " With Shell on, Web off removes no tool from its sessions." if boxes is None or "web" in boxes \
                else ""
            options.append(f"{step}. Cost: {', and '.join(costs) or 'none'}.{web} Its shell still reaches the "
                           f"internet, so most of the risk stays. To undo: {undo}.")
        options.append("Leave it as it is. Cost: the risk stays. When the owner chooses this, decide this report as "
                       "noted.")
        ask = "this one option" if len(options) == 1 else f"these {('two', 'three', 'four')[len(options) - 2]} options"
        # the changed key swap, Part C: a key whose table-made site the fleet manager switched off is a value on
        # purpose, and no option above offers the key swap for it
        switched = "" if not off else \
            (f" The fleet manager switched the table's site of "
             f"{named_few(off, SETTINGS_FIT_NAMED) if names else f'{len(off)} of these keys'} off, so its sessions "
             f"hold {'those keys' if len(off) > 1 else 'that key'} on purpose: switch_key_site with to=on gives "
             f"{'them' if len(off) > 1 else 'it'} the site again.")
        return (f"{who} reads {len(keys)} API key{'s' if several else ''} in its sessions "
                f"({named_few(keys, shown)}), and it has a shell and the web ({tools}).{rest} A text "
                f"from outside, a web page for example, can then make it send a key to another place.{fits}{switched} The "
                f"choice is the owner's: put {ask} on your weekly list. "
                + " ".join(f"({n}) {text}" for n, text in enumerate(options, 1))
                + " The hub makes no second finding while these settings stay.")
    # Each name where the finding still fits into one report. Else the placeholders as a number, then half of the
    # names of its keys, then the keys of an option as a number, then one name: the longest role, server and key
    # names fit so.
    named = f"{rest} ({named_few(placed, SETTINGS_PLACED_NAMED)})." if placed else ""
    bare = rest + "." if placed else ""
    for form in ((named, True, SETTINGS_KEYS_NAMED), (bare, True, SETTINGS_KEYS_NAMED),
                 (bare, True, SETTINGS_KEYS_NAMED // 2), (bare, False, SETTINGS_KEYS_NAMED // 2), (bare, False, 1)):
        text = words(*form)
        if len(text) <= REPORT_TEXT_MAX:
            break
    return text


def settings_check():
    """One pass over the team: a finding for each agent whose settings newly put the three together, and the end of
    each open finding whose settings are no longer there. Returns the ids of the reports that it made."""
    # the manager, by a read that an entry of a wrong shape cannot stop (manager_name reads each entry before it)
    mgr = next((n for n, a in agents().items() if isinstance(a, dict) and a.get("role") == "manager"), "manager")
    t0, made = now(), []
    ended = "UPDATE reports SET decided=?, decided_by=?, decision='noted', note=? WHERE (id=? OR collapsed_into=?) " \
            "AND decided IS NULL"
    with transaction():
        marks = {}
        # the marks, by the key's own index: `;` is the character after `:`. A write names the key in full
        # (f"settings_finding:{agent}"), so that test_rename finds the prefix and holds it to AGENT_KV.
        for row in read_rows("SELECT k, v FROM kv WHERE k>=? AND k<?", (SETTINGS_KV, SETTINGS_KV[:-1] + ";")):
            try:
                mark = json.loads(row["v"])
            except ValueError:
                mark = None
            known = isinstance(mark, dict) and read_row("SELECT 1 FROM reports WHERE id=? AND from_agent=?",
                                                        (mark.get("report"), HUB_REPORTER))
            marks[row["k"][len(SETTINGS_KV):]] = mark if known else None
        for agent in [name for name in marks if name not in agents()]:      # it left by a reload, with no removal
            DB.execute("DELETE FROM kv WHERE k=?", (f"settings_finding:{agent}",))
            del marks[agent]
        for agent in agents():
            try:
                found = settings_junction(agent)
                words = settings_words(agent, *found) if found else None
            except Exception:       # an entry of a wrong shape, in a team.json that the hub started with: it writes
                continue            # nothing about that agent, and it checks the others
            mark = marks.get(agent)
            if not found:
                if agent in marks:          # the three are no longer together: the next time is a new finding
                    DB.execute("DELETE FROM kv WHERE k=?", (f"settings_finding:{agent}",))
                    del marks[agent]
                continue
            keys, boxes = found
            if mark and [mark.get("keys"), mark.get("boxes")] == [keys, boxes]:
                # The same settings: their finding is open, or the manager decided it. An open one names the agent as
                # it is named now, after a rename or a new role, and a decided one stays as it was read. The history
                # search keeps the words of the first time, as it keeps each record as it was said.
                DB.execute("UPDATE reports SET about=?, text=? WHERE id=? AND decided IS NULL AND "
                           "(about IS NOT ? OR text IS NOT ?)", (agent, words, mark["report"], agent, words))
                continue
            rid = DB.execute("INSERT INTO reports(from_agent,from_task,to_agent,kind,text,about,severity,delivered,"
                             "created,request_id) VALUES(?,NULL,?,'proposal',?,?,'note','note',?,?)",
                             (HUB_REPORTER, mgr, words, agent, t0, SETTINGS_REQUEST + uuid.uuid4().hex)).lastrowid
            if mark:
                DB.execute(ended, (t0, HUB_REPORTER, f"The settings changed. {upref(rid)} replaces this finding.",
                                   mark["report"], mark["report"]))
            marks[agent] = {"keys": keys, "boxes": boxes, "report": rid}
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (f"settings_finding:{agent}", json.dumps(marks[agent])))
            log_row(HUB_REPORTER, f"settings check: {upref(rid)} is on {mgr}'s list of proposals, about {agent}")
            made.append(rid)
        live = {mark["report"] for mark in marks.values() if mark}
        for r in read_rows("SELECT id FROM reports WHERE from_agent=? AND decided IS NULL AND collapsed_into IS NULL "
                           "AND substr(request_id, 1, ?)=?", (HUB_REPORTER, len(SETTINGS_REQUEST), SETTINGS_REQUEST)):
            if r["id"] not in live:
                DB.execute(ended, (t0, HUB_REPORTER, "The settings changed: what this finding says is no longer there.",
                                   r["id"], r["id"]))
    return made


def settings_checked():
    """settings_check for the two places that run it, the end of apply_team and the hub's start: a check that fails
    stops neither of them (print: log() commits, and the records can be what failed)."""
    try:
        return settings_check()
    except Exception as e:
        print(f"WARNING: the settings check did not run: {type(e).__name__}: {e}", flush=True)
        return []


# ---------------------------------------------------------------- see_history: a number with the window before it
#
# attempts and calls are written on every attempt and every tool call, with the refusal text, and almost nothing read
# them. Every mode here reports the window and the window before it of the same length, because a number with no
# previous window is a reading and not a measure. There is no quality score and no single number that compares one
# agent with another: it would be read as a ranking and acted on as one, and agents differ by access and by duty.

HISTORY_WINDOW = 30             # days, by default
HISTORY_WINDOW_MAX = 365
HISTORY_ROWS = 12               # rows of one group in one mode
HISTORY_MODES = ("agents", "duties", "questions", "refusals", "accounts", "costs", "door", "kpis")
HISTORY_DETAIL = 60             # characters of a refusal that make it the same refusal


def history_window(a):
    """(days, the start of the window, the start of the window before it)."""
    asked = a.get("window")
    try:
        days = HISTORY_WINDOW if asked in (None, "") else int(asked)
    except (TypeError, ValueError):
        raise ToolError(f"window is a number of days, 1 to {HISTORY_WINDOW_MAX}.") from None
    if isinstance(asked, bool) or not 1 <= days <= HISTORY_WINDOW_MAX:
        raise ToolError(f"window is a number of days, 1 to {HISTORY_WINDOW_MAX}.")
    t0 = now()
    return days, t0 - days * 86400, t0 - 2 * days * 86400


def moved(now_n, before_n, unit=""):
    """"4 (3 before)" or "4 (none before)": the number and the window before it, which is what makes it a measure."""
    return f"{now_n}{unit} (" + (f"{before_n}{unit} before)" if before_n else "none before)")


def median(values):
    if not values:
        return None
    s = sorted(values)
    half = len(s) // 2
    return s[half] if len(s) % 2 else (s[half - 1] + s[half]) / 2


def normal_words(text, keep=12):
    """One question or one refusal as the words that make it the same one again: lower case, no punctuation, no
    numbers and no task ids, the first `keep` words. A plain rule, so a manager can see why two lines grouped."""
    words = [w for w in re.sub(r"[^a-z0-9 ]+", " ", str(text or "").lower()).split()
             if not w.isdigit() and not re.fullmatch(r"[tqpngrcoam]\d+", w)]
    return " ".join(words[:keep])


def history_agents(a, days, start, before):
    """Delivered, accepted, refused, how long an attempt took, attempts per task, restarts, limit episodes, tokens."""
    who = [a["agent"]] if a.get("agent") else [n for n in agents() if role_of(n) in ("worker", "lead")]
    out = [f"WHAT EACH AGENT DID, the last {days} days against the {days} before them"]
    for name in who:
        def tasks(since, until):
            return q("SELECT * FROM tasks WHERE owner=? AND delivered>=? AND delivered<? ", (name, since, until))
        new, old = tasks(start, now()), tasks(before, start)
        def minutes(since, until):
            return [(r["ended"] - r["started"]) / 60 for r in
                    q("SELECT started, ended FROM attempts WHERE ended IS NOT NULL AND started IS NOT NULL AND "
                      "ended>=? AND ended<? AND task IN (SELECT id FROM tasks WHERE owner=?)",
                      (since, until, name))]
        mid, mid_before = median(minutes(start, now())), median(minutes(before, start))
        tries = [t["attempt"] for t in new]
        # cause IS NULL: a limit this agent's own session reported. One it was held for because another agent on
        # its account spent the allowance (account_limits) is in history_accounts, counted apart.
        limits = q1("SELECT COUNT(*) n FROM agent_limits WHERE agent=? AND cause IS NULL AND since>=?",
                    (name, start))["n"]
        limits_before = q1("SELECT COUNT(*) n FROM agent_limits WHERE agent=? AND cause IS NULL AND since>=? "
                           "AND since<?", (name, before, start))["n"]
        # Each session once, in the window of its last activity: a helper reports its 500 newest sessions again
        # every 30 seconds, so `reported` is no time of spending (AUTONOMY.md P8, lane L7).
        tokens = q1("SELECT COALESCE(SUM(total),0) n FROM session_tokens WHERE agent=? AND last_activity>=? AND "
                    "last_activity<?", (name, start, now()))["n"]
        out.append(f"  {name}: delivered {moved(len(new), len(old))}; "
                   f"accepted {moved(len([t for t in new if t['accepted'] == 1]), len([t for t in old if t['accepted'] == 1]))}; "
                   f"refused {moved(len([t for t in new if t['accepted'] == 0]), len([t for t in old if t['accepted'] == 0]))}; "
                   f"not checked {len([t for t in new if t['accepted'] is None])}; "
                   + (f"an attempt took {mid:.0f} min in the middle "
                      + (f"({mid_before:.0f} min before); " if mid_before is not None else "(none before); ")
                      if mid is not None else "")
                   + (f"{sum(tries) / len(tries):.1f} attempts a task; " if tries else "")
                   + f"restarts {moved(sum(t['restarts'] or 0 for t in new), sum(t['restarts'] or 0 for t in old))}; "
                   + f"limit episodes {moved(limits, limits_before)}"
                   + (f"; {tokens:,} tokens reported" if tokens else ""))
    out.append("  These are counts, not a score: an agent's work is its access and its duties, so nothing here "
               "ranks one against another.")
    return out


def history_duties(a, days, start, before):
    where, args = "state!='retired'", []
    if a.get("duty"):
        where, args = "id=?", [parse_id(a["duty"], "duty")]
    if a.get("agent"):
        where, args = where + " AND agent=?", args + [a["agent"]]
    out = [f"WHAT THE DUTIES DID, the last {days} days against the {days} before them"]
    for r in q(f"SELECT * FROM responsibilities WHERE {where} ORDER BY id", tuple(args)):
        def cases(since, until):
            return q("SELECT * FROM duty_cases WHERE responsibility=? AND opened>=? AND opened<?",
                     (r["id"], since, until))
        new, old = cases(start, now()), cases(before, start)
        outcomes = {}
        for c in new:
            if c["outcome"]:
                outcomes[c["outcome"]] = outcomes.get(c["outcome"], 0) + 1
        out.append(f"  {rref(r['id'])} {duty_name(r['text'])} ({r['agent']}): cases {moved(len(new), len(old))}; "
                   f"of them a repeat {moved(len([c for c in new if c['repeated']]), len([c for c in old if c['repeated']]))}; "
                   f"open now {len([c for c in new if c['state'] == 'open'])}"
                   + ("; closed " + ", ".join(f"{k} {v}" for k, v in sorted(outcomes.items())) if outcomes else "")
                   + (f"; NOT IN ORDER: {r['marker_kind'].replace('_', ' ')}" if r["marker_kind"] else ""))
    if len(out) == 1:
        out.append("  No duty matches.")
    return out


def history_questions(a, days, start, before):
    """Grouped by asker and by the words of the question: an agent that asked the same thing four times is a line
    missing from a profile or from a knowledge file, not an agent that needs telling again."""
    where, args = "asked>=? AND answer_task IS NULL", [start]      # B5's way up: a person's question is not here
    if a.get("agent"):
        where, args = where + " AND asker=?", args + [a["agent"]]
    groups = {}
    for r in q(f"SELECT * FROM questions WHERE {where} ORDER BY id", tuple(args)):
        groups.setdefault((r["asker"], normal_words(r["text"])), []).append(r)
    old = {}
    for r in q("SELECT * FROM questions WHERE asked>=? AND asked<? AND answer_task IS NULL", (before, start)):
        old[(r["asker"], normal_words(r["text"]))] = old.get((r["asker"], normal_words(r["text"])), 0) + 1
    out = [f"WHAT WAS ASKED, the last {days} days against the {days} before them: "
           f"{moved(sum(len(v) for v in groups.values()), sum(old.values()))} question(s)"]
    for key, rows in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:HISTORY_ROWS]:
        rows.sort(key=lambda r: r["id"])
        unanswered = len([r for r in rows if r["answer"] is None])
        out.append(f"  {key[0]} asked this {moved(len(rows), old.get(key))}"
                   + (f", {unanswered} never answered" if unanswered else "")
                   + f": {clip(rows[0]['text'], 200)}"
                   + (f" (Q-{', Q-'.join(str(r['id']) for r in rows[:6])})" if len(rows) > 1 else ""))
    if len(out) == 1:
        out.append("  Nothing was asked in this window.")
    elif any(len(v) > 1 for v in groups.values()):
        out.append("  A question asked twice is an answer that is nowhere: put it in the agent's profile, in a "
                   "knowledge file, or in the task's own words.")
    return out


# The calls of no narrowed pair (narrowed_from), as a condition on `calls`: with no mark (calls.scope_person, which a
# call of a locked window keeps also after a widening), not of a narrowed pair's task, and not of a locked window of a
# pair that has a list now, whose read_messages, reply and read_attachment carry no task. The task part also hides the
# task's ref for a wide window's calls under a task that has its person now; the last two parts cover a row that a hub
# of the release before stores with no mark (person-scope-call-mark.md).
CALLS_NOT_NARROWED = ("calls.scope_person IS NULL AND "
                      "NOT EXISTS (SELECT 1 FROM tasks n WHERE n.id=calls.task AND n.scope_person IS NOT NULL) AND "
                      "NOT EXISTS (SELECT 1 FROM conversations c JOIN person_scopes s ON s.person=c.person AND "
                      "s.agent=c.agent WHERE c.id=calls.conversation)")
CALLS_NOT_ANSWER = f"NOT EXISTS (SELECT 1 FROM kv ak WHERE ak.k='{ANSWER_KEY}'||calls.task)"   # B5's way up


def history_refusals(a, days, start, before):
    """calls WHERE ok=0, grouped by agent, tool and the words of the refusal (a page tool's by agent and tool alone:
    refusal_said). The cheapest self-diagnosis the fleet has, and the table has been full of it all along. A narrowed
    pair's calls are in neither window (CALLS_NOT_NARROWED): their words, their task and their count stay with that
    pair, and the two windows compare the same rows. Nor are the calls of an answer task of B5's way up
    (CALLS_NOT_ANSWER), whose refusals can quote its person's question."""
    where, args = f"ok=0 AND ts>=? AND {CALLS_NOT_NARROWED} AND {CALLS_NOT_ANSWER}", [start]
    if a.get("agent"):
        where, args = where + " AND agent=?", args + [a["agent"]]
    groups, old = {}, {}

    def key_of(r):
        return r["agent"], r["name"], "" if r["name"] in PAGE_TOOLS else normal_words(r["detail"], 10)
    for r in q(f"SELECT *, {W1_CALL_OF_RUN} w1_run FROM calls WHERE {where}", tuple(args)):
        groups.setdefault(key_of(r), []).append(r)
    for r in q(f"SELECT * FROM calls WHERE ok=0 AND ts>=? AND ts<? AND {CALLS_NOT_NARROWED} AND {CALLS_NOT_ANSWER}",
               (before, start)):
        old[key_of(r)] = old.get(key_of(r), 0) + 1
    out = [f"WHAT WAS REFUSED, the last {days} days against the {days} before them: "
           f"{moved(sum(len(v) for v in groups.values()), sum(old.values()))} refused call(s)"]
    for key, rows in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:HISTORY_ROWS]:
        rows.sort(key=lambda r: r["id"])
        tasks = sorted({tref(r["task"]) for r in rows if r["task"]})
        # the calls of a deleted agent whose name went free are under spent_name, which is no agent's name
        who = key[0] if ":" not in key[0] else f"{key[0].split(':', 1)[0]} (deleted)"
        run = any(r["w1_run"] for r in rows)        # W1 2.3: a group that holds a run's call gives no words
        out.append(f"  {who} / {key[1]}: {moved(len(rows), old.get(key))}"
                   + (f" on {', '.join(tasks[:4])}" if tasks else "")
                   + f": {refusal_said(key[0], key[1], rows[-1]['detail'], HISTORY_DETAIL * 3, run)}")
    if len(out) == 1:
        out.append("  Nothing was refused in this window.")
    return out


# A condition on `calls`: the call is one of a run of a duty with a person (w1_run_task: a task with trigger_id and
# source_conversation)
W1_CALL_OF_RUN = ("EXISTS (SELECT 1 FROM tasks w1_c WHERE w1_c.id=calls.task AND w1_c.trigger_id IS NOT NULL AND "
                  "w1_c.source_conversation IS NOT NULL)")


def refusal_said(agent, name, detail, limit, run=False):
    """The words of a refused call of tool `name` for a reader that is not its caller: a line of the manager's circles,
    or a lead's or the manager's read of what was refused. A refusal can quote an argument of its call ("'<value>' is
    not a task id"), so the refusal of an agent whose Shell box is off is not passed on: no words of its sessions go up
    (H7).
    Nor are the words of a refusal in a run of work for one person (run; W1 2.3, piece 3b): a refusal of
    message_contact, for example, holds the person's name and their messages. Nor are those of a page tool: they can
    say what an artifact holds, and only its keeper and the owner open it; a record of before said its title. The
    count, the tool and the task say enough to look at it."""
    if shell_off(agent):
        return "its Shell box is off, so the words of its refusal are not passed on"
    if run:
        return "it is work for one person, whose words are that person's, so the words of its refusal are not passed on"
    if name in PAGE_TOOLS:
        return "only the keeper and the owner open an artifact, so the words of its refusal are not passed on"
    return clip(detail, limit)


def history_accounts(a, days, start, before):
    """The usage limits each agent ran into, and how long they held its work. A limit another agent on the same
    account reported (account_limits) held this agent's work too, and it is counted apart: it is not a limit this
    agent ran into, and reading it as one would make a worker on a shared account look like the worse agent."""
    who = [a["agent"]] if a.get("agent") else list(agents())
    out = [f"WHAT THE ACCOUNTS DID, the last {days} days against the {days} before them"]
    for name in who:
        new = q("SELECT * FROM agent_limits WHERE agent=? AND since>=?", (name, start))
        old = q("SELECT * FROM agent_limits WHERE agent=? AND since>=? AND since<?", (name, before, start))
        if not new and not old:
            continue
        # a hold of its own route that its own desktop task caused (spread_limit) is the same episode as that one's
        ids = {r["id"] for r in new}
        new = [r for r in new if r["cause"] not in ids]
        held = sum((r["ended"] or now()) - r["since"] for r in new)
        shared = [r for r in new if r["cause"]]
        out.append(f"  {name} ({(agents().get(name) or {}).get('account') or 'no owner label'}): "
                   f"limit episodes {moved(len(new) - len(shared), len([r for r in old if not r['cause']]))}"
                   + (f", {len(shared)} of them an allowance another agent on the account spent" if shared else "")
                   + (f", {span(held)} of held work" if held else "")
                   + (f", {len([r for r in new if not r['reset_known']])} without a reset time" if new else ""))
    if len(out) == 1:
        out.append("  No agent ran into a usage limit in either window.")
    return out


# ---------------------------------------------------------------- costs: what the work cost (AUTONOMY.md P8, L7)
#
# Judged by rework and not by acceptance, because an AI lead may accept weak work: a result is clean when no follow-up
# task fixed it, its case key did not come back, and no person of the agent's conversations corrected it. Each
# period against the one before it, per task kind, with a minimum count, so that two tasks are not read as a trend.
# Both periods are priced at the runtime facts' list prices of now, so a change of price does not read as a change
# of work. On a subscription the account's usage window is the real cost, so each agent's points of its window are
# here as well, with what is left of each window before it resets.

COSTS_MINIMUM = 3       # results of one task kind in each period before the two periods are compared


def costs_scope(agent):
    """The agents whose costs `agent` sees: its own; a lead its team's as well; the fleet manager every agent's."""
    role = role_of(agent)
    if role == "manager":
        return list(agents())
    return [agent] + (team_below(agent) if role == "lead" else [])


def costs_sums(rows, book):
    """What some sessions spent: their four kinds of tokens, model calls, list dollars, the share of their input that
    came from the cache, the mean share of their first call that did, and their points of their accounts' windows.
    A session from before helper feature session_kinds counts as a session and nothing more."""
    known = [r for r in rows if r["input"] is not None]
    out = {"sessions": len(rows), "measured": len(known), **{k: sum(r[k] or 0 for r in known)
                                                            for k in (*TOKEN_KINDS, "calls")}}
    costs = [c for c in (session_cost(r, book) for r in known) if c is not None]
    read = out["input"] + out["cache_read"] + out["cache_write"]
    firsts = [r["first_cache_share"] for r in known if r["first_cache_share"] is not None]
    shares = [r["window_share"] for r in rows if r["window_share"] is not None]
    return dict(out, cost=round(sum(costs), 4) if costs else None,
                cache_share=round(out["cache_read"] / read, 4) if read else None,
                first_cache_share=round(sum(firsts) / len(firsts), 4) if firsts else None,
                window_share=round(sum(shares), 2) if shares else None)


def costs_results(agent, since, until):
    """The results that `agent` delivered in [since, until), each with its kind and its rework: the follow-up tasks
    that fixed it, a later case of its duty's key that came back, and the corrections by staff, which are the
    follow-ups that a conversation opened (lane L2's tasks.source_conversation, when there is one)."""
    talk = "source_conversation" in {c["name"] for c in read_rows("PRAGMA table_info(tasks)")}
    out = []
    for t in read_rows("SELECT * FROM tasks WHERE owner=? AND state='completed' AND delivered>=? AND delivered<?",
                       (agent, since, until)):
        fixes = read_rows("SELECT * FROM tasks WHERE follows=?", (t["id"],))
        staff = [f for f in fixes if talk and f["source_conversation"]]
        case = read_row("SELECT responsibility, key FROM duty_cases WHERE id=?", (t["duty_case"],)) \
            if t["duty_case"] else None
        back = bool(case and read_row("SELECT 1 FROM duty_cases WHERE responsibility=? AND key=? AND id>? AND "
                                      "repeated=1 LIMIT 1", (case["responsibility"], case["key"], t["duty_case"])))
        out.append({"task": t["id"], "kind": task_kind_of(t), "follow_ups": len(fixes) - len(staff),
                    "repeats": int(back), "corrections": len(staff)})
    return out


def costs_kinds(agent, since, until, book):
    """{(kind, task kind): what that kind of work of `agent` cost in [since, until), its results and their rework,
    its cost for each clean result, and its fleet calls for each task}."""
    groups = {}

    def group(key):
        return groups.setdefault(key, {"rows": [], "results": 0, "clean": 0, "follow_ups": 0, "repeats": 0,
                                       "corrections": 0, "tasks": 0, "fleet_calls": 0})
    for r in read_rows("SELECT * FROM session_tokens WHERE agent=? AND last_activity>=? AND last_activity<?",
                       (agent, since, until)):
        group((r["kind"] or "standing", r["task_kind"]))["rows"].append(r)
    for res in costs_results(agent, since, until):
        g = group(res["kind"])
        g["results"] += 1
        g["clean"] += not (res["follow_ups"] or res["repeats"] or res["corrections"])
        for k in ("follow_ups", "repeats", "corrections"):
            g[k] += res[k]
    for r in read_rows("SELECT t.*, c.n AS fleet_calls FROM (SELECT task, COUNT(*) n FROM calls WHERE agent=? AND "
                       "task IS NOT NULL AND ts>=? AND ts<? GROUP BY task) c JOIN tasks t ON t.id=c.task",
                       (agent, since, until)):
        g = group(task_kind_of(r))
        g["tasks"] += 1
        g["fleet_calls"] += r["fleet_calls"]
    out = {}
    for key, g in groups.items():
        sums = costs_sums(g.pop("rows"), book)
        out[key] = dict(sums, **g, cost_per_clean=round(sums["cost"] / g["clean"], 4)
                        if g["clean"] and sums["cost"] is not None else None,
                        fleet_calls_per_task=round(g["fleet_calls"] / g["tasks"], 2) if g["tasks"] else None)
    return out


def costs_deleted(before, start, end, book):
    """The entries of a reading of the whole fleet for the agents that the owner deleted and that spent in [before, end)
    (the owner's yes of 17 November 2026 to its mock: "Yes, as drawn"): the name that each had, the time of its delete,
    and its sessions of each period, which keep its name while its row does and go under spent_name once the name is
    free. Its kinds of work, checks, model changes and points of a window are not listed. With them, the agents of the
    reading add up to what every session of each period spent."""
    team, gone = list(agents()), {}
    for r in read_rows(f"SELECT * FROM session_tokens WHERE last_activity>=? AND last_activity<? AND agent NOT IN "
                       f"({','.join('?' * len(team))}) ORDER BY last_activity", (before, end, *team)):
        gone.setdefault(r["agent"], []).append(r)
    out = []
    for stored, rows in sorted(gone.items()):
        name, _, at = stored.partition(":deleted:")
        out.append({"agent": name, "deleted": float(at) if at else deleted_at(name),
                    # a session from before AUTONOMY.md P8 has no runtime
                    "runtime": next((r["runtime"] for r in reversed(rows) if r["runtime"]), None),
                    "now": costs_sums([r for r in rows if r["last_activity"] >= start], book),
                    "before": costs_sums([r for r in rows if r["last_activity"] < start], book), "kinds": []})
    return out


def costs_view(names, start, end, minimum=COSTS_MINIMUM):
    """What the work of these agents cost in [start, end), each number with the period of the same length before it
    (AUTONOMY.md P8): for each agent and each kind of its work, for each check, and for each account they spend
    from. GET /ui/costs answers it, and see_history what="costs" says it. A reading of every agent of the team is a
    reading of the whole fleet, so it has the agents that the owner deleted too (costs_deleted): GET /ui/costs with no
    agent, and the fleet manager's see_history with none. A lead's team never holds the manager."""
    t0, before, book = now(), start - (end - start), price_book()
    out = {"from": start, "to": end, "before": before, "minimum": minimum, "unit": "list dollars",
           "prices": book, "agents": [], "checks": [], "accounts": [], "model_changes": [],
           # plan P9.7: the model and effort of routine work on each runtime of these agents, the owner's own first
           "routine": {r: facts_now(TEAM, r)["routine"] for r in dict.fromkeys(
               (agents().get(n) or {}).get("runtime") for n in names) if r in RUNTIMES}}
    for name in names:
        rows = read_rows("SELECT * FROM session_tokens WHERE agent=? AND last_activity>=? AND last_activity<?",
                         (name, before, end))
        new, old = costs_kinds(name, start, end, book), costs_kinds(name, before, start, book)
        kinds = [{"kind": key[0], "task_kind": key[1], "now": new.get(key), "before": old.get(key),
                  "compared": bool(new.get(key) and old.get(key) and new[key]["results"] >= minimum
                                   and old[key]["results"] >= minimum)}
                 for key in sorted(set(new) | set(old), key=lambda k: (k[0], str(k[1])))]
        out["agents"].append({"agent": name, "runtime": (agents().get(name) or {}).get("runtime"),
                              "helper_kinds": "session_kinds" in helper_features(name),
                              "now": costs_sums([r for r in rows if r["last_activity"] >= start], book),
                              "before": costs_sums([r for r in rows if r["last_activity"] < start], book),
                              "kinds": kinds})
    if set(names) == set(agents()):
        out["agents"] += costs_deleted(before, start, end, book)
    marks = ",".join("?" * len(names))
    quiet = "runs" in {c["name"] for c in read_rows("PRAGMA table_info(trigger_runs)")}       # lane L4's count
    for t in read_rows(f"SELECT id, agent FROM triggers WHERE agent IN ({marks}) ORDER BY id", tuple(names)):
        check = {"trigger": t["id"], "agent": t["agent"]}
        for when, (since, until) in (("now", (start, end)), ("before", (before, start))):
            runs = read_rows("SELECT state" + (", runs" if quiet else "") + " FROM trigger_runs "
                             "WHERE trigger_id=? AND finished>=? AND finished<?", (t["id"], since, until))
            spent = costs_sums(read_rows("SELECT * FROM session_tokens WHERE agent=? AND kind='wake' AND "
                                         "task_kind=? AND last_activity>=? AND last_activity<?",
                                         (t["agent"], f"trigger {t['id']}", since, until)), book)
            # lane L4: a wake is a run that started one; new lines that went into the check's open wake joined it,
            # and the third failure in a row, which wakes the agent once, is still a failure
            if send_rule_id(t["id"]):      # WAKEUPS-INTERFACE.md 8: a send is no wake
                runs = [r for r in runs if r["state"] != "started"]
            check[when] = {"wakes": len([r for r in runs if r["state"] == "started"]),
                           "joined": len([r for r in runs if r["state"] == "joined"]),
                           "quiet": sum((r["runs"] or 1) if quiet else 1 for r in runs if r["state"] == "quiet"),
                           "failed": len([r for r in runs if r["state"] == "error"]), "cost": spent["cost"]}
        out["checks"].append(check)
    for key, g in sorted(account_groups(t0).items()):
        mine = [n for n in g["agents"] if n in names]
        if not mine:
            continue
        reading, main = g["reading"] or {}, main_window(g["reading"], t0)
        since = main["resets_at"] - main["window_minutes"] * 60 if main else None
        shares = {n: round(read_row("SELECT COALESCE(SUM(window_share),0) s FROM session_tokens WHERE agent=? AND "
                                    "account=? AND last_activity>=?", (n, key, since))["s"], 2) for n in mine} \
            if main else {}
        out["accounts"].append({"account": key, "runtime": g["runtime"], "agents": mine, "state": g["state"]["state"],
                                "read_at": reading.get("collected_at"), "shares": shares,
                                "windows": [{"label": w["label"], "used_percent": w["used_percent"],
                                             "left_percent": round(max(0.0, 100 - w["used_percent"]), 2),
                                             "resets_at": w["resets_at"], "window_minutes": w["window_minutes"],
                                             "main": w is main} for w in reading.get("windows") or []]})
    out["model_changes"] = [{"agent": r["agent"], "by": r["by"], "from": json.loads(r["from"] or "null"),
                             "to": json.loads(r["to"] or "null"), "why": r["why"], "at": r["at"]}
                            for r in read_rows(f'SELECT id, agent, by, "from", "to", why, at FROM model_changes WHERE '
                                               f'agent IN ({marks}) AND at>=? AND at<? ORDER BY id',
                                               (*names, before, end))]
    return out


COSTS_BY = ("day", "hour", "agent", "model", "kind", "machine", "task")     # GET /ui/costs by=: the parts of a token series


def costs_by(value):
    """The parts that GET /ui/costs by= names, in its own order, or None when it names none."""
    if value is None or not str(value).strip():
        return None
    parts = [p.strip().lower() for p in str(value).split(",")]
    if any(p not in COSTS_BY for p in parts) or len(set(parts)) != len(parts):
        raise ToolError("by is one or more of day, hour, agent, model, kind, machine and task, with commas between them.")
    return parts


def session_tasks_for(pairs):
    """{(slot_agent, session_id): newest task id} for a set of (agent, session_id) pairs from token_slots.
    Uses the thread_session_of index in chunks so a 90-day read never scans thread_events; each session maps to
    at most one task (the newest task of that owner whose thread records name it, matching session_kind), so
    summing over by=task never double-counts tokens and reconciles with by=agent."""
    if not pairs:
        return {}
    sids = sorted({sid for _, sid in pairs if sid})
    if not sids:
        return {}
    by_owner = {}
    for slot_agent, _ in pairs:
        owner, _, at = slot_agent.partition(":deleted:")
        try:
            deleted = float(at) if at else None
        except ValueError:
            deleted = None
        by_owner.setdefault(owner, set()).add((slot_agent, deleted))
    found = {}
    for i in range(0, len(sids), 500):
        chunk = sids[i:i + 500]
        marks = ",".join("?" * len(chunk))
        for r in read_rows(
                f"SELECT t.owner AS owner, json_extract(te.data, '$.session_id') AS sid, "
                f"t.id AS tid, t.created AS created "
                f"FROM thread_events te JOIN tasks t ON t.id=te.task "
                f"WHERE te.type='session' AND json_extract(te.data, '$.session_id') IN ({marks})",
                tuple(chunk)):
            for slot_agent, deleted in by_owner.get(r["owner"], ()):
                if deleted is not None and (r["created"] or 0) > deleted:
                    continue
                key = (slot_agent, r["sid"])
                if key in pairs and r["tid"] > found.get(key, -1):
                    found[key] = r["tid"]
    return found


def costs_series(names, start, end, by, everyone=False):
    """The tokens of these agents' sessions in [start, end), by the parts that `by` names (the lane "Tokens by day and
    model", owner API 1.260; plus `task` in costs_by_task): from token_slots, each slot in the period of its start; a
    day in the fleet's own time zone; a kind of work as session_kind gave it to the session (standing when none did, as
    costs_kinds counts it); a task as the newest task of that agent whose thread records name the session (None for a
    chat or standing session, matching session_kind so sums reconcile with by=agent); and the list dollars of the rows
    that have a price, at the runtime facts' prices of now, each model at its own, as session_cost prices a session.
    everyone: a reading of the whole fleet, which has the agents that the owner deleted too, each with the time of its
    delete, as costs_view has them. SQL adds up each group of the parts that it needs, each model with its runtime for
    its prices, so Python reads one row for each group; Handler.ui_costs reads it in a moment of its own
    (state_moment), with no lock held."""
    import datetime
    zone, book, team = goal_settings()[2], price_book(), list(agents())
    by_task = "task" in by
    columns = []
    if "day" in by or "hour" in by:
        columns.append("ts.slot AS slot")
    columns += [f"{column} AS {name}" for part, column, name in (
        ("agent", "ts.agent", "agent"), ("kind", "st.kind", "kind"), ("machine", "ts.machine", "machine"))
        if part in by]
    if by_task:
        if "agent" not in by:
            columns.append("ts.agent AS agent")
        columns.append("ts.session_id AS session_id")
    columns += ["ts.model AS model", "st.runtime AS runtime"]
    names_in = "" if everyone else f" AND ts.agent IN ({','.join('?' * len(names))})"
    sql = (f"SELECT {', '.join(columns)}, " + ", ".join(f"SUM(ts.{k}) {k}" for k in SLOT_FIELDS) +
           " FROM token_slots ts LEFT JOIN session_tokens st ON st.agent=ts.agent AND st.session_id=ts.session_id "
           f"WHERE ts.slot>=? AND ts.slot<?{names_in} GROUP BY " + ", ".join(c.split(" AS ")[0] for c in columns))
    fetched = read_rows(sql, (start, end, *([] if everyone else names)))
    session_tasks = session_tasks_for({(r["agent"], r["session_id"]) for r in fetched}) if by_task else {}
    days, hours, groups = {}, {}, {}
    for r in fetched:
        parts = {"model": r["model"] or None}
        if "day" in by:
            if r["slot"] not in days:
                days[r["slot"]] = datetime.datetime.fromtimestamp(r["slot"], zone).date().isoformat()
            parts["day"] = days[r["slot"]]
        if "hour" in by:
            if r["slot"] not in hours:
                hours[r["slot"]] = datetime.datetime.fromtimestamp(r["slot"], zone).strftime("%Y-%m-%dT%H:00")
            parts["hour"] = hours[r["slot"]]
        if "agent" in by:
            parts["agent"] = r["agent"]
        if "kind" in by:
            parts["kind"] = r["kind"] or "standing"
        if "machine" in by:
            parts["machine"] = r["machine"]
        if by_task:
            parts["task"] = session_tasks.get((r["agent"], r["session_id"]))
        g = groups.setdefault(tuple(parts[p] for p in by), {**dict.fromkeys(SLOT_FIELDS, 0), "cost": None})
        for k in SLOT_FIELDS:
            g[k] += r[k]
        price = token_price(book.get(r["runtime"]), r["model"] or None)       # own/ costs nothing on every runtime
        if price:
            g["cost"] = (g["cost"] or 0) + sum(r[k] * price[k] for k in TOKEN_KINDS) / 1e6
    rows, total = [], {**dict.fromkeys(SLOT_FIELDS, 0), "cost": None}
    for key, g in sorted(groups.items(),
                         key=lambda item: [(v is None, v if isinstance(v, int) else str(v)) for v in item[0]]):
        row = dict(zip(by, key))
        if "agent" in row and row["agent"] not in team:
            name, _, at = row["agent"].partition(":deleted:")
            row.update(agent=name, deleted=float(at) if at else deleted_at(name))
        for k in SLOT_FIELDS:
            total[k] += g[k]
        if g["cost"] is not None:
            total["cost"] = (total["cost"] or 0) + g["cost"]
        rows.append(dict(row, **{k: g[k] for k in SLOT_FIELDS},
                         cost=None if g["cost"] is None else round(g["cost"], 4)))
    since = kv_get(TOKEN_SLOTS_FROM)
    return {"from": start, "to": end, "by": by, "unit": "list dollars", "zone": zone.key, "slot_seconds": SLOT_SECONDS,
            "exact_from": float(since) if since else None, "rows": rows,
            "total": dict(total, cost=None if total["cost"] is None else round(total["cost"], 4))}


def costs_money(value):
    return "not measured" if value is None else f"${value:,.2f}" if value >= 0.1 else f"${value:.3f}"


def costs_size(n):
    return f"{n / 1e6:.1f}M" if n >= 1e6 else f"{n / 1e3:.0f}K" if n >= 1e3 else str(n)


def costs_day(ts):
    """A day as a line of the costs names it ("18 Nov"), in the fleet's own time zone."""
    import datetime
    at = datetime.datetime.fromtimestamp(ts, goal_settings()[2])
    return f"{at.day} {at.strftime('%b')}"


def costs_kind_name(kind, task_kind):
    """A kind of work as a line names it."""
    if kind == "standing":
        return "standing sessions"
    if kind == "case":
        return f"cases of {task_kind or 'a duty that is gone'}"
    if kind == "wake":
        return f"wakes of {str(task_kind).replace('trigger', 'check')}"
    if kind == "conversation":
        return "conversation tasks"
    return f"tasks of goal {task_kind}" if str(task_kind).startswith("G-") else "other tasks"


def costs_count(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def costs_share(value):
    return "none measured" if value is None else f"{value * 100:.0f}%"


def costs_text(view, days, viewer):
    """see_history what="costs": the view as lines a session reads, each number with the period before it."""
    def was(now_v, before_v, show):
        return show(now_v) + (f" ({show(before_v)} before)" if before_v is not None else " (none before)")

    def spent(sums):            # a deleted agent's line, as its mock drew it: no session is $0.00
        return costs_money(sums["cost"]) if sums["sessions"] else "$0.00"
    out = [f"WHAT THE WORK COST, the last {days} days against the {days} before them, at the list prices of the "
           f"runtime facts now, so a price change does not read as a change of work. On a subscription account a list "
           f"price is a weight, not money spent: its usage window is the real cost. Rework, not acceptance, judges a "
           f"result: it is clean when no follow-up fixed it, its case key did not come back and no person corrected "
           f"it."]
    for a in view["agents"]:
        n, b = a["now"], a["before"]
        if "deleted" in a:      # costs_deleted: one line, with no kinds of work
            said = [a["runtime"]] if a["runtime"] else []
            said.append(f"deleted on {costs_day(a['deleted'])}" if a["deleted"] else "deleted")
            out.append(f"  {a['agent']} ({', '.join(said)}): {spent(n)} in {costs_count(n['sessions'], 'session')} "
                       f"({b['sessions']} before); {spent(b)} before")
            continue
        if not n["sessions"] and not b["sessions"] and not a["kinds"]:
            continue
        out.append(f"  {a['agent']} ({a['runtime']}): {was(n['cost'], b['cost'], costs_money)} in "
                   f"{costs_count(n['sessions'], 'session')} ({b['sessions']} before); input "
                   f"{costs_size(n['input'])}, cache reads {costs_size(n['cache_read'])}, cache writes "
                   f"{costs_size(n['cache_write'])}, output "
                   f"{costs_size(n['output'])}; cache share {was(n['cache_share'], b['cache_share'], costs_share)}; "
                   f"first call from the cache {was(n['first_cache_share'], b['first_cache_share'], costs_share)}"
                   + (f"; {n['calls'] / n['measured']:.1f} model calls a session" if n["measured"] else "")
                   + (f"; {n['window_share']:g} points of its account's window" if n["window_share"] is not None
                      else "")
                   + ("" if a["helper_kinds"] else "; its helper reports totals only until it takes this release"))
        largest = sorted(a["kinds"], key=lambda k: (-((k["now"] or {}).get("cost") or 0),
                                                     -((k["before"] or {}).get("cost") or 0)))
        for k in largest[:HISTORY_ROWS]:
            kn, kb = k["now"] or {}, k["before"] or {}
            name = costs_kind_name(k["kind"], k["task_kind"])
            line = (f"    {name}: {was(kn.get('cost'), kb.get('cost'), costs_money)} in "
                    f"{costs_count(kn.get('sessions', 0), 'session')}")
            if kn.get("results") or kb.get("results"):
                line += (f"; {costs_count(kn.get('results', 0), 'result')}, {kn.get('clean', 0)} without rework "
                         f"({kb.get('clean', 0)} of {kb.get('results', 0)} before)")
                rework = [costs_count(kn[x], w) + after for x, w, after in (
                    ("follow_ups", "follow-up", ""), ("repeats", "key", " back"),
                    ("corrections", "correction", " by staff")) if kn.get(x)]
                line += f"; rework: {', '.join(rework)}" if rework else ""
                line += (f"; {was(kn.get('cost_per_clean'), kb.get('cost_per_clean'), costs_money)} a clean result"
                         if k["compared"] else
                         f"; fewer than {view['minimum']} results in a period, so not compared")
            if kn.get("fleet_calls_per_task") is not None:
                line += f"; {kn['fleet_calls_per_task']:g} fleet calls a task"
            if kn.get("cache_share") is not None:
                line += f"; cache share {costs_share(kn['cache_share'])}"
            out.append(line)
        if len(largest) > HISTORY_ROWS:
            out.append(f"    and {len(largest) - HISTORY_ROWS} more kinds of work, each of which cost less")
    for c in view["checks"]:
        n, b = c["now"], c["before"]
        if any(n[k] or b[k] for k in ("wakes", "joined", "quiet", "failed")):
            out.append(f"  check {c['trigger']} of {c['agent']}: {n['wakes']} wakes ({b['wakes']} before)"
                       + (f", {n['joined']} runs added lines to an open wake ({b['joined']})"
                          if n["joined"] or b["joined"] else "")
                       + f", {n['quiet']} quiet runs ({b['quiet']}), {n['failed']} failed ({b['failed']}); its "
                         f"wakes cost {was(n['cost'], b['cost'], costs_money)}")
    for acc in view["accounts"]:
        windows = "; ".join(f"{w['label']} {w['used_percent']:g}% used, {w['left_percent']:g}% left"
                            + (f", resets {until_clock(w['resets_at'])}" if w["resets_at"] else "")
                            for w in acc["windows"]) or "no window read"
        main = next((w for w in acc["windows"] if w["main"]), None)
        out.append(f"  the {acc['runtime']} account of {', '.join(acc['agents'])}: {windows}"
                   + (f". Points of its {main['label']} window: "
                      + ", ".join(f"{n} {p:g}" for n, p in acc["shares"].items())
                      + ", with its use outside the fleet spread over them" if main else ""))
    for m in view["model_changes"]:
        out.append(f"  {history_time(m['at'])} {m['by']} set {m['agent']} to {costs_model(m['to'])} (it was "
                   f"{costs_model(m['from'])}): {m['why']}")
    if len(out) == 1:
        out.append("  No session was measured in either period.")
    if role_of(viewer) in ("manager", "lead"):
        routine = "; ".join(f"{runtime} {costs_model(view['routine'][runtime])}" for runtime in view["routine"]
                            if view["routine"][runtime])
        out.append("  Change one thing at a time and read the next period: set_agent_model changes the model or effort "
                   "of an agent you give work to, inside its own account."
                   + (f" For routine work the runtime facts give: {routine}." if routine else ""))
    return out


def costs_model(m):
    return f"{(m or {}).get('model') or 'its default model'}, {(m or {}).get('effort') or 'its default effort'}"


MODEL_WHY_MAX = 300     # characters of the reason for one model change


def t_set_agent_model(agent, a):
    """AUTONOMY.md P8: an agent's one changer -- the agent that gives it its tasks (task_giver): its lead, or the fleet
    manager for an agent with no lead -- sets its model and effort inside the account it has, while the setting
    model_changes is on: only what its runtime offers on its machine now (offered), written as the owner's settings
    write them, and recorded in model_changes."""
    target = str(a.get("agent") or "").strip()
    if target not in agents():
        raise ToolError(f"There is no agent {target} in the team.")
    giver = task_giver(target)
    if giver != agent:
        raise ToolError(f"{target}'s model is the owner's to change." if not giver else
                        f"{cannot_act_words(reports_to(target))}, so {giver} changes {target}'s model and effort."
                        if giver != reports_to(target) else
                        f"{target} reports to {giver}, which is the one that changes its model and effort.")
    if not setting("model_changes"):
        raise ToolError("The owner turned model changes off (the setting model_changes). The model stays as it is.")
    new = {k: None if str(a.get(k) or "").strip().lower() in ("", "default") else str(a[k]).strip()
           for k in ("model", "effort")}
    if new["model"] is not None and not MODEL_NAME.fullmatch(new["model"]) or \
            new["effort"] is not None and not EFFORT_NAME.fullmatch(new["effort"]):
        raise ToolError("model is a model name its runtime offers, and effort 1 to 20 letters a-z, or \"default\".")
    why = " ".join(str(a.get("why") or "").split())
    if not why or len(why) > MODEL_WHY_MAX:
        raise ToolError(f"why is one line of at most {MODEL_WHY_MAX} characters: what this change should improve, "
                        f"which the next period's costs then show.")
    guard(agent, why)
    old = {k: agents()[target].get(k) for k in ("model", "effort")}
    # The AI providers build (spec 3.3): at a seller of several makers the owner names the model, and this tool
    # changes the effort only.
    if (lifecycle.model_account(team_read(), agents()[target]) or {}).get("makers") == "many":
        if str(a.get("model") or "").strip() and new["model"] != old["model"]:
            raise ToolError(SELLER_MODEL)
        new["model"] = old["model"]
    if new == old:
        return f"{target} already runs {costs_model(new)}. Nothing changed."
    try:
        if new["model"] or new["effort"]:
            offered(target, new["model"], new["effort"])

        def change(team):
            entry = team["agents"].get(target)
            if entry is None:
                return False
            for k, v in new.items():
                if v is None:
                    entry.pop(k, None)          # absent is the runtime's own default
                else:
                    entry[k] = v
            return True
        result = save_integration(None, change, f"{agent} set {target} to {costs_model(new)}", by=agent)
    except Refusal as e:
        raise ToolError(f"{e} A model or an effort that its runtime does not offer on its own account is the "
                        f"owner's to bring in.") from None
    if not result["changed"]:
        return f"{target} is no longer in team.json. Nothing changed."
    told = request_update(target, result["revision"]) == "requested"
    if new["model"] != old["model"]:
        account_check_due(target)       # the AI providers build, D21: the new model of a model account is checked
    with transaction():
        DB.execute('INSERT INTO model_changes(agent,by,"from","to",why,at) VALUES(?,?,?,?,?,?)',
                   (target, agent, json.dumps(old), json.dumps(new), why, now()))
    return (f"{target} runs {costs_model(new)} from its next session (it was {costs_model(old)}). Revision "
            f"{result['revision'][:12]}." + (f" Its helper loads it first, and no new session of {target} starts "
                                              f"until it has." if told else "")
            + " Read its costs with see_history after the next period, and keep the change or undo it.")


def history_costs(a, days, start, before):
    """see_history what="costs": the agents of a["scope"]."""
    return costs_text(costs_view(a["scope"], start, now()), days, a["viewer"])


def t_see_history(agent, a):
    """One reader with modes, so the manager asks for the measure it needs and carries nothing else in its session.
    A worker or a lead reads one mode, its costs: its own, and a lead its team's as well (AUTONOMY.md P8)."""
    # spec 7.4 and privacy between colleagues (B5): what a person's words drive reads no KPI, and no cost either: the
    # agent's counts of reply tasks by day tell a person how much the others used it (the SMB audit's P6 reader, MUST 2)
    if contact_session(agent):
        raise ToolError("A session that a person's message drives reads no history of the fleet: no cost and no KPI.")
    manager = role_of(agent) == "manager"
    # a lead reviews its team's KPIs too (lanes/agent-kpis.md, spec 7.6); a worker's number reaches it in its task. A
    # lead's owner chat reads its team's KPIs alone (KPIs version 2, 4.4)
    modes = ("kpis",) if chat_context(agent) else HISTORY_MODES if manager else ("costs", "kpis") \
        if role_of(agent) == "lead" and setting("kpis") else ("costs",)
    what = str(a.get("what") or modes[0]).strip().lower()
    if what not in modes:
        raise ToolError("what must be one of " + ", ".join(modes) + ".")
    who = str(a.get("agent") or "").strip()
    if who and who not in agents():
        raise ToolError(f"There is no agent {who} in the team.")
    scope = costs_scope(agent)
    if who and who not in scope:
        raise ToolError(f"You read the {what} of {', '.join(scope)}, and {who} is not one of them.")
    a = dict(a, agent=who or None, scope=[who] if who else scope, viewer=agent)
    if what == "kpis" and not setting("kpis"):
        raise ToolError(KPIS_OFF.replace("so nothing changed", "so there is nothing to read"))
    if what == "kpis" and a.get("window") in (None, ""):
        a["window"] = KPI_REVIEW_DAYS
    days, start, before = history_window(a)
    lines = {"agents": history_agents, "duties": history_duties, "questions": history_questions,
             "refusals": history_refusals, "accounts": history_accounts,
             "costs": history_costs, "door": history_door, "kpis": history_kpis}[what](a, days, start, before)
    if not manager:
        return "\n".join(lines + ['see_history with ' + ('what="costs|kpis", ' if len(modes) > 1 else '')
                                  + 'window=<days>' + (', agent="<name>" of your team.' if len(scope) > 1 else ".")])
    return "\n".join(lines + [f'see_history with what="{"|".join(x for x in HISTORY_MODES if x != what)}", '
                              f'window=<days>, agent="<name>" or duty="R-<id>".'])


# ---------------------------------------------------------------- circle_sweep: the hub sees a repetition by itself
#
# Six things the hub can see with SQL and no AI turn. It reports the circle and decides nothing: it never cancels,
# reassigns or blocks anything on a pattern match, because the one case where the third attempt was right is exactly
# the one an automatic rule would kill. One message to the manager when the set changes, never one per circle and
# never one per tick.

CIRCLE_QUESTION_DAYS = 14       # the same question twice inside this is a circle
CIRCLE_CHAIN = 3                # tasks in one follows chain whose last one ended badly
CIRCLE_CHAIN_SAYS = (" A chain is often one reading of the cause, tried once more. When its results do not show the "
                     "cause, give the cause itself as a task of its own before one more follow-up: at least two "
                     "causes that exclude each other, each tested against the data (rules/manager.md).")
CIRCLE_RESTARTS = 2             # counted losses in a row of one task: its automatic restarts stopped (plan C6)
CIRCLE_REFUSALS = 5             # identical refusals inside one task
CIRCLE_NARROW = 256             # open tasks, and refused calls of theirs, that refused_again still reads task by task
CIRCLE_SHOWN = 10


def circle_chain(t):
    """The follows chain that ends at task row `t`, nearest first, and a few more than it takes to be a circle. It
    stops at a narrowed pair's task, which the manager's notice does not name (narrowed_from)."""
    chain, seen, nxt = [t], {t["id"]}, t["follows"]
    while nxt and nxt not in seen and len(chain) <= CIRCLE_CHAIN + 3:
        p = q1("SELECT * FROM tasks WHERE id=?", (nxt,))
        if not p or narrowed_from(p, None):
            break
        chain.append(p)
        seen.add(p["id"])
        nxt = p["follows"]
    return chain


def refused_again():
    """The rows of section 4 of circles(): each group of CIRCLE_REFUSALS or more refused calls of one task, one agent
    and one tool whose words begin the same; a page tool's by the tool alone, whose words nobody reads here
    (refusal_said): two of them would be one key twice. A group of a task that ended can be among them: the caller asks
    for the open task again.

    Only an open task's refusals are said, and most refused calls are of tasks that ended. So with at most
    CIRCLE_NARROW open tasks that have at most CIRCLE_NARROW refused calls together, it reads the calls of those tasks
    alone (the index call_task_ok), and with no open task none. In every other case the full statement decides, as it
    did for all of them before. It decides too where the short read could say it otherwise: a group whose words differ
    after their first HISTORY_DETAIL characters, of which SQLite shows any one, and two groups of one task, whose order
    ORDER BY task leaves open. Then nothing of the short read is used.

    Its statements are of one moment: the timers' pass holds LOCK for the whole check (tick_slice), and a read of the
    state has its own moment (q)."""
    words = f"CASE WHEN name IN ({','.join('?' * len(PAGE_TOOLS))}) THEN '' ELSE SUBSTR(detail,1,?) END"
    full = ("SELECT task, agent, name, detail, COUNT(*) n FROM calls WHERE ok=0 AND task IS NOT NULL AND "
            f"scope_person IS NULL AND {CALLS_NOT_ANSWER} GROUP BY task, agent, name, {words} HAVING "
            "n>=? ORDER BY task", (*PAGE_TOOLS, HISTORY_DETAIL, CIRCLE_REFUSALS))
    ids = [r["id"] for r in q(f"SELECT id FROM tasks WHERE {OPEN_TASK} LIMIT {CIRCLE_NARROW + 1}")]
    if not ids:
        return []
    of_open = f"task IN ({','.join('?' * len(ids))})"
    if len(ids) > CIRCLE_NARROW or \
            q1(f"SELECT 1 FROM calls WHERE {of_open} AND ok=0 LIMIT 1 OFFSET {CIRCLE_NARROW}", ids):
        return q(*full)
    rows = q("SELECT task, agent, name, detail, COUNT(*) n, MIN(detail) IS MAX(detail) AS uniform FROM calls WHERE "
             f"ok=0 AND task IS NOT NULL AND scope_person IS NULL AND {of_open} AND {CALLS_NOT_ANSWER} GROUP BY task, "
             f"agent, name, {words} HAVING n>=? ORDER BY task",
             (*ids, *PAGE_TOOLS, HISTORY_DETAIL, CIRCLE_REFUSALS))
    if not all(r["uniform"] for r in rows) or len({r["task"] for r in rows}) < len(rows):
        return q(*full)
    return rows


def circles(t0):
    """[(signature, one line)] of every circle the hub can see now."""
    found = []
    # 1. the same question twice: an answer that lives nowhere, so it is asked again
    groups = {}
    # (but the questions of a removed person's tasks, which all read the same now: person_remove, REMOVED_WORDS)
    # (and no person's question of B5's way up, whose text is the asker's alone)
    for r in q("SELECT * FROM questions WHERE asked>? AND text<>? AND answer_task IS NULL",
               (t0 - CIRCLE_QUESTION_DAYS * 86400, REMOVED_WORDS)):
        groups.setdefault((r["asker"], normal_words(r["text"])), []).append(r)
    for (asker, _), rows in sorted(groups.items()):
        if len(rows) < 2:
            continue
        rows.sort(key=lambda r: r["id"])
        found.append((f"question:{asker}:{rows[-1]['id']}",
                      f"{asker} asked the same thing {len(rows)} times in {CIRCLE_QUESTION_DAYS} days "
                      f"(Q-{', Q-'.join(str(r['id']) for r in rows[:6])}): {clip(rows[0]['text'], 160)}"))
    # 2. a follows chain that keeps failing
    for t in q(f"SELECT * FROM tasks WHERE follows IS NOT NULL AND (outcome IN ('failed','rejected') OR accepted=0) "
               f"AND NOT ({OPEN_TASK}) ORDER BY id"):
        if narrowed_from(t, None):
            continue                # the manager's notice names no narrowed pair's task (narrowed_from)
        chain = circle_chain(t)
        if len(chain) >= CIRCLE_CHAIN:
            found.append((f"chain:{t['id']}",
                          f"{tref(t['id'])} is the {len(chain)}{'rd' if len(chain) == 3 else 'th'} task of one chain "
                          f"and ended "
                          f"{t['outcome'] or 'unaccepted'} too: "
                          f"{' <- '.join(tref(x['id']) for x in chain)}. {clip(t['title'], 100)}"))
    # 3. one task whose sessions were lost again and again and left nothing: `restarts` counts the losses in a row
    # that counted (plan C6), and at CIRCLE_RESTARTS the hub restarts it no more by itself. A task whose sessions
    # are lost while they work is no circle: its requester gets a quiet note every LOST_NOTE losses (session_lost).
    for t in q(f"SELECT * FROM tasks WHERE restarts>=? AND {OPEN_TASK} ORDER BY id", (CIRCLE_RESTARTS,)):
        if narrowed_from(t, None):
            continue
        found.append((f"restarts:{t['id']}:{t['restarts']}",
                      f"{tref(t['id'])} ({t['owner']}) lost {t['restarts']} sessions in a row that left nothing and is "
                      f"still {t['state']}: {clip(t['title'], 100)}"))
    # 4. one session asking for the same refused thing
    # (and no call with a mark: a locked window's, also of a task that a widening gave back)
    for r in refused_again():       # nor an answer task's (B5's way up)
        t = q1(f"SELECT * FROM tasks WHERE id=? AND {OPEN_TASK}", (r["task"],))
        if not t or narrowed_from(t, None):
            continue                # the locked window's refusals: their words and its task stay with that pair
        found.append((f"refusals:{r['task']}:{r['name']}:{r['n'] // CIRCLE_REFUSALS}",
                      f"{r['agent']} called {r['name']} on {tref(r['task'])} {r['n']} times and was refused every "
                      f"time: {refusal_said(r['agent'], r['name'], r['detail'], 160, w1_run_task(t))}"))
    # 5. a case, or a task of an agent whose Shell box is off, that comes back again and again at its own times
    found += case_reminder_circles()
    # Two agents that only talk are no circle here: the talk guard refuses their next message and tells the manager
    # once (agent_limit).
    return found


def circle_watched(found, t0):
    """When each circle the hub can see now was first seen, kept in kv: circle_sweep says the rule for a chain only in
    the notice that first names that chain. A circle that is gone leaves the map, so the same thing coming back later
    is a new sighting."""
    try:
        was = json.loads(kv_get("circle_watch") or "{}")
    except ValueError:
        was = {}

    def first(sig):
        try:
            return float(was[sig][0])
        except (KeyError, TypeError, ValueError, IndexError):
            return t0
    kept = {sig: [first(sig), line] for sig, line in found}
    kv_set("circle_watch", json.dumps(kept) if kept else None)
    return kept


def up_unread(receiver, key):
    """True when what `receiver` left unread went up to the top and stays unread there: the manager's own, or a
    lead's that the manager was told of (lead_unread_sweep) and left unread too (the owner, 29 October 2026: the
    manager acts for a lead that does not). tasks_stuck reads it; no screen of the owner's shows what it finds."""
    if receiver in (None, manager_name()):
        return True
    told = kv_get(f"lead_unread:{key}")
    return bool(told) and not_acting(manager_name(), int(told))


def lead_unread_sweep(t0):
    """From the hub tick: what a lead had a turn after and left unread -- the notice that a task it requested is
    stuck (stuck_told), a report that it was named and did not decide (chased) -- goes to the manager, once for each
    notice. So does a stuck notice of a lead that cannot act on its task any more (lead_left), whose session reads
    nothing. The manager asks the lead, or acts where it may. The owner's System status shows none of them (owner API
    1.331): the manager manages its team."""
    mgr, lines, keys = manager_name(), [], []
    for t in q(f"SELECT * FROM tasks WHERE {OPEN_TASK} ORDER BY id"):
        told = kv_get(f"stuck_notice:{t['id']}")
        key = f"stuck:{t['id']}:{told}"
        if not told or t["requester"] in (None, mgr) or kv_get(f"lead_unread:{key}") or \
                active_hold(t["id"]) or task_limit(t) or os_user_held(t["owner"]) or parked(t["id"]) or \
                waits_for_sign_in(t) or not (not_acting(t["requester"], int(told)) or lead_left(t["requester"], t)):
            continue
        lines.append(f"{tref(t['id'])} ({clip(t['title'], 60)}, owner {t['owner']}): {t['requester']} was told that "
                     f"it is stuck")
        keys.append(key)
    for r in open_reports(kinds=False):
        receiver, key = r["to_agent"], upref(r["id"])
        told = kv_get(f"chased:{receiver}:{key}")
        if not told or receiver == mgr or not gives_subtasks(receiver) or report_for_manager(r) or \
                kv_get(f"lead_unread:{key}") or not not_acting(receiver, int(told)):
            continue
        lines.append(f"{key} [{r['kind']}] from {r['from_agent']}: {receiver} was named it to decide")
        keys.append(key)
    if not lines:
        return
    event = emit(mgr, "say", "[hub] An agent that gave out this work had a turn after these and left them unread:\n" +
                 "\n".join(f"  {line}" for line in lines) + "\nAsk that agent with message_agent, or settle them "
                 "yourself where it cannot act any more.")
    for key in keys:
        kv_set(f"lead_unread:{key}", event)


# A task that nothing is moving (tasks_stuck). Every alarm the hub raises about one task goes to its requester once,
# and a requester that is not the manager and is not acting on it (plan C10: it had a turn after the notice and left
# the notice unread) passes it to the manager (lead_unread_sweep). No clock decides it, and the board's Stalled mark
# shows it. Since owner API 1.331 no screen of the owner's shows this list: the manager manages its team.


def tasks_stuck(t0):
    """[(when its requester was told, one line)] of the open tasks whose requester had a turn after the notice that
    the task is stuck and left that notice unread, oldest first. A requester that read the notice decides; what a lead
    leaves unread goes to the manager (lead_unread_sweep), and shows here only when the manager left it unread too.
    Since owner API 1.331 no screen of the owner's shows this list.

    **Deliberate quiet is not stuckness**: a held task, a task that a usage limit holds (task_limit: its agent's own,
    or for a screen task its screen route's), a task whose agent waits for its sign-in and a parked task are left out
    whole."""
    out = []
    for t in q(f"SELECT * FROM tasks WHERE {OPEN_TASK} ORDER BY id"):
        if active_hold(t["id"]) or task_limit(t) or os_user_held(t["owner"]) or parked(t["id"]):
            continue
        told = kv_get(f"stuck_notice:{t['id']}")
        if not told or waits_for_sign_in(t) or \
                not (not_acting(t["requester"], int(told)) or (t["requester"] not in (None, manager_name())
                                                              and lead_left(t["requester"], t))) or \
                not up_unread(t["requester"], f"stuck:{t['id']}:{told}"):        # a lead's: the manager's first
            continue
        stretch = json.loads(kv_get(f"turn_empty:{t['id']}") or "null") or {}      # one read: a turn end can clear it
        if not t["live_path"] and t["stalled_since"]:      # liveness found it with no path
            says = f"has no live path and is still {t['state']}: {t['stalled_reason'] or 'no reason recorded'}"
        elif t["restarts"] >= LOST_IN_A_ROW:
            says = "lost its session again and again, and the hub starts it no more by itself"
        elif t["nudge_level"] >= 2 and kv_get(f"no_tools:{t['id']}") == f"told:{t['attempt']}":
            says = "got no fleet tools in two sessions, and nothing took it up since"       # tools_never_came
        elif t["nudge_level"] >= 2 and stretch.get("untaken") and stretch.get("attempt") == t["attempt"]:
            says = "took none of the lines of its messages, and nothing took it up since"      # turn_end_check
        elif t["nudge_level"] >= 2:
            says = "ended two turns in a row with nothing waiting for it, and nothing took it up since"
        else:
            continue        # it moves again: a new turn, a new attempt or a live path ended what the notice said
        since = q1("SELECT created FROM events WHERE id=?", (int(told),))["created"]
        out.append((since, f"{tref(t['id'])} ({clip(t['title'], 60)}, owner {t['owner']}) {says}"))
    return sorted(out)


def circle_sweep(t0):
    """From the hub tick: the circles the fleet is running in, to the manager, when a new one joins them. The hub
    reports; the decision stays the manager's."""
    if t0 - float(kv_get("circle_sweep_at") or 0) < goal_settings()[0] * 60:
        return
    kv_set("circle_sweep_at", t0)
    found = circles(t0)
    seen = circle_watched(found, t0)        # before the signature check: an unchanged set keeps its first sighting
    if not sweep_news("circle_sweep_sig", [s for s, _ in found]):
        return
    # A chain that this notice names for the first time, among the lines it shows: said where the manager stands when
    # it decides the next follow-up (the owner, 15 November 2026, "do 3 and 4 too"; rules/manager.md has the rule). A
    # session that starts from the earlier result takes that result's reading of the cause with it, so one more
    # follow-up is that reading once more. A chain's line stays in every later notice, because nothing ends a chain:
    # the sentence does not, or the manager would read it again for a chain that it settled.
    chain = any(sig.startswith("chain:") and seen[sig][0] == t0 for sig, _ in found[:CIRCLE_SHOWN])
    emit(manager_name(), "say", f"[hub] {len(found)} thing(s) look like running in circles:\n" +
         "\n".join("  " + line for _, line in found[:CIRCLE_SHOWN]) +
         (f"\n  and {len(found) - CIRCLE_SHOWN} more." if len(found) > CIRCLE_SHOWN else "") +
         "\nThe hub only sees the pattern and changes nothing: the third attempt is sometimes the right one. Decide "
         "each: write the answer where it is read next time (a profile, a knowledge file, the task's own words), "
         "give the work to a suitable agent, settle the access, cancel what nothing needs, or leave it as it is. "
         "see_history tells you what moved and what did not." +
         (CIRCLE_CHAIN_SAYS if chain else ""), extra=LATER_SAY)


ALLOWANCE_STAGES = {"pace": 1, "last": 2, "spent": 3}  # allowance_worth_saying's why, each one worse than the one before
ALLOWANCE_SAME = 3600           # seconds: two readings of one window whose resets are closer than this are one window


def allowance_sweep(t0):
    """From the hub tick: the manager's own allowance, to the manager, while it can still do something about it.

    It is the one allowance the whole fleet passes through, and the manager cannot see it: see_capacity lists every
    agent but itself, so the number was in the hub and in front of nobody. It is a warning for the manager and not
    for the owner's phone: it once named raise_needs_you, and the owner was paged with an item whose own words said
    nothing was needed (22 October 2026). Since 17 November 2026 it asks for no message to the owner either: what the
    manager puts off waits for the next message that the owner needs (the owner: "Dont spam with messages!").

    Once per window, and once more for each worse stage of it. What was said is kept for each window of the account
    (allowance_said: {label: its reset and the stage}), and only the window's own reset ends it. Until 22 October 2026
    the signature was the window's id, its exact reset and the stage, and it was cleared whenever nothing was worth
    saying, so a reading that moved the reset by a moment said it all again, and so did a pace that dipped under the
    line for one sweep: every 15 minutes, each copy one more turn of the manager over its whole context. The warning
    about the allowance was what spent it. It is quiet too (QUIET_SAY): it asks for nothing at once, so it comes with
    the manager's next read and wakes nothing.

    The accounts of its team come in a message of their own (team_allowance_news), by the same rule."""
    if t0 - float(kv_get("allowance_sweep_at") or 0) < goal_settings()[0] * 60:
        return
    kv_set("allowance_sweep_at", t0)
    mgr = manager_name()
    try:
        team_allowance_news(mgr, t0)
    except Exception:
        print_fault()       # a fault of the team's part never costs the manager its own warning of this sweep
    said, w, why = allowance_ahead(mgr)
    if not said:
        return              # what was said stays: a pace that dips under the line and back is the same warning
    if not allowance_news("allowance_said", [(w["label"], w, why, {})], t0):
        return
    emit(mgr, "say", f"[hub] YOUR OWN ALLOWANCE: {said} Every question, every result and every permission prompt of "
         f"this fleet waits for you, so when it is gone the fleet stops with you. Until the reset, work in fewer and "
         f"bigger steps, and put off what can wait. This is a warning for you and not a Needs-you item: the owner "
         f"is not paged about a limit, and what you put off waits for the next message that they need. This is your "
         f"own allowance and not a reason to move "
         f"work to an agent with more left: suitability comes first, as it always does. The hub says this once for "
         f"this window, and again only if it gets worse.", extra=QUIET_SAY)


def allowance_news(store, items, t0):
    """The names of these (name, window, why, facts) items that are news: a window that was not said yet, or a worse
    stage of one that was (ALLOWANCE_STAGES). What was said is kept in kv `store` ({name: its reset, the stage and the
    facts of the item when it was news}), and only the window's own reset ends it, so a reading that moves the reset
    by a moment, or a pace that dips under the line for one sweep, says nothing again (allowance_sweep). The reset that
    a reading gives is kept even when nothing is said, so a reset that creeps is still this window."""
    try:
        known = json.loads(kv_get(store) or "{}")
    except ValueError:
        known = {}
    known = {k: v for k, v in (known if isinstance(known, dict) else {}).items() if isinstance(v, dict) and
             not (isinstance(v.get("resets_at"), (int, float)) and v["resets_at"] < t0 - ALLOWANCE_SAME)}
    news = []
    for name, w, why, facts in items:
        last, reset = known.get(name, {}), w["resets_at"]
        was = last.get("resets_at")
        same = bool(last) and (reset is None and was is None or reset is not None and isinstance(was, (int, float))
                               and abs(reset - was) < ALLOWANCE_SAME)
        worse = ALLOWANCE_STAGES[why] > (ALLOWANCE_STAGES.get(last.get("stage"), 0) if same else 0)
        known[name] = dict(last if same else {}, **(facts if worse else {}), resets_at=reset,
                           stage=why if worse else last.get("stage"))
        if worse:
            news.append(name)
    kv_set(store, json.dumps(known))
    return news


def team_allowance_news(mgr, t0):
    """From allowance_sweep: each account of the team that the manager's own runtime does not spend, to the manager,
    while there is something to do about it: once for each window, and once more for each worse stage of it, in one
    message for the accounts whose news came in this sweep; and the end of each such window, in one line.

    The owner's health screen says only the manager's own account (health_view). A worker's account was a line there
    too, whose way on was "Tell Manager what must not wait.", and the manager itself heard of it only when it called
    see_capacity or when a session was refused. The owner, 24 November 2026: "The manager should proactively know and
    ASK me ONLY when it has a question that's important, but it needs to MANAGE the team, not ask me to send a
    message." So the manager hears it here, by itself, and it asks him only as rules/manager.md says for capacity
    that is missing: tell_owner, and a Needs-you item only for work that he asked for that only his change starts.

    An account with a hold says nothing here: start_limit told the manager when the hold began, and end_limits tells
    it the end. A window that it heard of here and that resets with no hold since gets its line of the end, so the
    manager's own line to the owner at the end of a problem that it told him of waits for no reminder of its own. A
    spent window and an end wake the manager within the hour (LATER_SAY), because the next session on a spent one is
    refused and an end is the owner's news too; a pace is quiet (QUIET_SAY)."""
    store = "allowance_said_team"
    try:
        known = json.loads(kv_get(store) or "{}")
    except ValueError:
        known = {}
    known = {k: v for k, v in (known if isinstance(known, dict) else {}).items() if isinstance(v, dict)}
    ended = [name for name, v in sorted(known.items()) if v.get("stage") and
             isinstance(v.get("resets_at"), (int, float)) and v["resets_at"] <= t0]
    if ended:
        ends = [f'  {known[name].get("who") or "an account of your team"}: the window '
                f'"{clip(known[name].get("label") or "", 40)}" of that account has reset.' for name in ended
                if not read_row("SELECT 1 FROM agent_limits WHERE account=? AND since>=?",
                                (known[name].get("account"), known[name].get("at") or 0))]
        kv_set(store, json.dumps({k: v for k, v in known.items() if k not in ended}))
        if ends:
            emit(mgr, "say", "[hub] YOUR TEAM'S ALLOWANCE IS BACK:\n" + "\n".join(ends) + "\nIf you told the owner of "
                 "it, tell them that it has ended, and withdraw a Needs-you item of yours about it (withdraw_need).",
                 extra=LATER_SAY)
    found = {}
    for g in account_groups(t0).values():
        if g["holds"] or g["state"]["state"] == "unknown":
            continue        # a hold it was told of, or a reading the hub cannot trust
        seen = allowance_worth_saying(g["reading"], t0)
        spenders = account_spenders(g) if seen else []
        if spenders and (mgr, True) not in spenders:        # its own account is allowance_sweep's
            found[f"{g['key']} {seen[0]['label']}"] = (g, spenders, *seen)
    words = {name: spender_words(spenders, lambda a: a) for name, (_g, spenders, *_seen) in found.items()}
    news = allowance_news(store, [(name, w, why, {"who": words[name], "label": w["label"], "account": g["key"],
                                                  "at": name not in ended and (known.get(name) or {}).get("at") or t0})
                                  for name, (g, _s, w, _p, why) in found.items()], t0)
    if not news:
        return
    lines = []
    for name in sorted(news):
        g, spenders, w, pace, why = found[name]
        lines.append(f"  {words[name]}: the {g['runtime']} window \"{clip(w['label'], 40)}\" of the account that "
                     f"{'they spend' if len(spenders) > 1 else 'it spends'} is {w['used_percent']:g}% used and resets "
                     + (until_clock(w["resets_at"], t0) if w["resets_at"] else "at a time it did not give")
                     + (f". At the pace of this window so far it is gone before then ({pace:.0f}% of it by the "
                        f"reset)." if why == "pace" else ". Almost nothing is left of it." if why == "last" else
                        ". Nothing is left of it.")
                     + f" The reading is {span(t0 - g['reading']['collected_at'])} old.")
    spent = any(found[name][4] == "spent" for name in news)
    emit(mgr, "say", "[hub] YOUR TEAM'S ALLOWANCE:\n" + "\n".join(lines) + "\nThis is yours to manage: the owner gets "
         "no warning about a worker's account. Give the work that cannot wait for the reset to an agent that suits it "
         "and spends another account, and let the rest wait (set_reminder brings you back at the reset). When work "
         "that cannot wait has no suitable agent with allowance left, tell the owner with tell_owner what account "
         "capacity is missing: money and a new account are theirs. Raise it with raise_needs_you only when work the "
         "owner asked for is stopped and only their change starts it again; a usage limit that resets by itself is a "
         "warning, not a Needs-you item. The hub says this once for each window, and again only if it gets worse.",
         extra=LATER_SAY if spent else QUIET_SAY)


# ---------------------------------------------------------------- the manager's resume brief
#
# The standing session is the fleet's single point of forgetting: when it dies, everything it worked out goes except
# what the hub stores. Its start said "read the rules, read your profile, read_messages, see_team" - a cold start,
# and see_team is over a hundred lines of everything. This is where it stood, in a few dozen lines, assembled from
# readers that already exist, and it is cheaper than the start it replaces by one large tool call.

RESUME_ROWS = 4                 # rows of one block
RESUME_TASKS = 24               # and of the open tasks


def resume_lines(t0):
    out = []
    goals = q("SELECT * FROM goals WHERE state IN ('active','paused') ORDER BY id")
    for g in goals[:RESUME_ROWS]:
        step = q1("SELECT * FROM goal_steps WHERE goal=? AND state IN ('doing','todo') "
                  "ORDER BY state='todo', n LIMIT 1", (g["id"],))
        out.append(f"  {gref(g['id'])} [{g['state']}] {clip(g['title'], 80)} -> next: "
                   + clip(step["text"] if step else (g["next_step"] or "nothing is written"), 120)
                   + (f" ({tref(step['task'])})" if step and step["task"] else "")
                   + (f" -- NEEDS ATTENTION: {g['marker_kind'].replace('_', ' ')}" if g["marker_kind"] else ""))
    if len(goals) > RESUME_ROWS:
        out.append(f"  and {len(goals) - RESUME_ROWS} more goal(s): see_goals.")
    if not goals:
        out.append("  No goal is open.")
    duties = q("SELECT * FROM responsibilities WHERE state='active' AND marker_kind IS NOT NULL ORDER BY id")
    if duties:
        out.append("Duties not in order: " + "; ".join(f"{rref(r['id'])} {duty_name(r['text'])} ({r['agent']}): "
                                                       f"{r['marker_kind'].replace('_', ' ')}"
                                                       for r in duties[:RESUME_ROWS])
                   + (f"; and {len(duties) - RESUME_ROWS} more" if len(duties) > RESUME_ROWS else "")
                   + ". see_responsibilities.")
    waits = door_waits_after()
    if waits:
        out.append(f"The door's parts wait after {waits}, whose door check passed: once its Operator's normal work "
                   f"there through the door with rule calls passed (test 6), call door_rollout with go true.")
    # The newest first, because they are what the conversation before this one gave out: until 23 December 2026 the
    # eight oldest stood here, and the manager gave some work out a second time.
    # a narrowed pair's task is in no line, in no count and in no "and N more" (narrowed_from): it is filtered before
    # the slice, and its question too
    tasks = [t for t in q(f"SELECT * FROM tasks WHERE {OPEN_TASK} ORDER BY id DESC") if not narrowed_from(t, None)]
    if tasks:
        out.append("Newest open tasks first:")
        for t in tasks[:RESUME_TASKS]:
            out.append(f"  {tref(t['id'])} [{t['state']}] {clip(t['title'], 70)} -- {t['owner']}, quiet "
                       f"{ago(t['last_activity'])}"
                       + (f", waiting on {t['waiting_on']}" if t["waiting_on"] else "")
                       # see_team's words, because a lead, a person, the owner or the hub gave many of these tasks
                       + (f"; given to {t['owner']} because: {clip(t['why'], 120)}" if t["why"] else ""))
        if len(tasks) > RESUME_TASKS:
            out.append(f"  and {len(tasks) - RESUME_TASKS} more: see_team.")
    else:
        out.append("No task is open.")
    # Only what this session can act on. These two read every agent's work, so a lead's unchecked subtask and a
    # question asked of a lead stood here as the manager's to do, check_result and answer refused both as another
    # agent's, and a question whose task had ended -- or that its asker went on from with a default -- stood here
    # for ever, with "answer." after it.
    waiting = [t for t in q("SELECT * FROM tasks WHERE state IN ('completed','failed','rejected') AND accepted IS NULL "
                            "AND COALESCE(requester, ?)=? ORDER BY id", (manager_name(), manager_name()))
               if not narrowed_from(t, None)]
    if waiting:
        out.append("Results waiting for your check: " + ", ".join(f"{tref(t['id'])} ({t['owner']}, {t['state']})"
                                                                  for t in waiting[:RESUME_ROWS * 2])
                   + (f" and {len(waiting) - RESUME_ROWS * 2} more" if len(waiting) > RESUME_ROWS * 2 else "")
                   + ". check_result.")
    asks = q(f"SELECT * FROM questions WHERE answer IS NULL AND assumed IS NULL AND COALESCE(requester, ?)=? "
             f"AND task IN (SELECT id FROM tasks WHERE {OPEN_TASK}) AND task NOT IN (SELECT id FROM tasks WHERE "
             f"scope_person IS NOT NULL) AND answer_task IS NULL ORDER BY id", (manager_name(), manager_name()))
    if asks:
        out.append("Open questions: " + "; ".join(f"Q-{r['id']} from {r['asker']}: {clip(r['text'], 90)}"
                                                  + picture_short(r) for r in asks[:RESUME_ROWS])
                   + (f"; and {len(asks) - RESUME_ROWS} more" if len(asks) > RESUME_ROWS else "") + ". answer.")
    reports = managers_reports()
    if reports:
        shown = reports[:RESUME_ROWS]
        if any(r["kind"] == "harness" for r in shown):
            out.append(f"Open reports ({len(reports)}):")
            for r in shown:
                line = report_line(r)
                if r["kind"] == "harness":
                    line += " [hub] decide_report is optional for harness reports."
                elif r["kind"] not in ("lesson_for_others", "proposal"):
                    line += " [hub] decide_report is required."
                out.append(line)
        else:
            out.append(f"Reports waiting for your decision ({len(reports)}):")
            out += [report_line(r) for r in shown]
            out.append("  decide_report.")
    # a join item (Teams design 4, S9) is the hub's own, and the owner's alone: the manager has nothing to do with it
    needs = [r for r in q("SELECT * FROM needs WHERE answer IS NULL AND kind IS NOT ? ORDER BY id", (JOIN_KIND,))
             if not need_marked(r)]     # B5's way up: its card is its answer session's, and its title the asker's
    if needs:
        # an item that another agent raised (its secret request, its conversation's question) is answered to it alone,
        # so the manager raises its own when its work needs the same (t_request_secret)
        out.append("With the owner: " + ", ".join(f"N-{r['id']} {clip(r['title'], 60)}"
                                                  + (f" (asked by {r['by']})" if r["by"] != manager_name() else "")
                                                  + need_aside(r) for r in needs[:RESUME_ROWS])
                   + (f" and {len(needs) - RESUME_ROWS} more (see_team)" if len(needs) > RESUME_ROWS else "")
                   + ". Do not raise your own again: an item asked by another agent is answered to that agent alone.")
    decided = q("SELECT ts, what FROM log WHERE agent=? ORDER BY id DESC LIMIT ?", (manager_name(), RESUME_ROWS * 2))
    if decided:
        out.append("What you did last: " + "; ".join(f"{clip(r['what'], 70)} ({ago(r['ts'])} ago)"
                                                     for r in decided))
    first = first_jobs_line() or first_after_line()     # P5 3.4: a session that starts again reads them again
    if first:
        out.append(first)
    # Its own allowance, as allowance_start_text already gives a worker its own: the first text of every manager
    # session, so a session that starts cold does not plan a week of work it cannot pay for.
    mine = allowance_ahead(manager_name())[0]
    if mine:
        out.append(f"YOUR OWN ALLOWANCE: {mine} Fewer and bigger turns until the reset. It is a warning, not a "
                   f"Needs-you item: what you put off waits for the next message that the owner needs.")
    return out


def manager_parts_line():
    """The brief's first line (plan P9.3): the parts of the rules that the manager reads beside RULES.md. The start
    that its helper writes names RULES.md and its profile only."""
    return (f"Read {' and '.join(rules_files(rules_parts(manager_name()))[1:])} too, the parts of the rules for the "
            f"manager, if your context does not hold them yet.\n")


def manager_resume_text(parts=True):
    """Where the fleet stood at the moment this session started, for the first prompt of the standing session. It
    carries no plan of its own: every line of it is written down somewhere the next session can read again. parts:
    name the manager's parts of the rules first, for a session whose start does not hold them (stable_standing)."""
    t0 = now()
    # Masked on the way out, as start_text is: these lines carry what agents wrote — report texts, task titles,
    # question texts — and a login registered after any of them was stored was never masked at the write. Line by line
    # where a login stays that the mask cannot place (mask_message), with the logins read once (logins_held): one such
    # login, as JSON writes one with a quote, made the whole brief MASK, and the manager's session started blind.
    with logins_held(secret_key()):
        text = (
            (manager_parts_line() if parts else "")
            + "Where the fleet stands, as the hub has it (nothing here is only in this session):\n"
            + "\n".join(resume_lines(t0))
            + team_start_text(manager_name())               # the team directory (P9.1)
            + people_elsewhere_text(manager_name())         # the people of every list
            + standing_start_text(manager_name(), reader=None).rstrip("\n")   # its items (L3, 6.4)
            + kpi_parent_text(manager_name()).rstrip("\n")     # the KPI parent's line (spec 7.4)
            # its skills, where its stable text does not list them (design v4 D3)
            + skills_start_text(manager_name(), not parts).rstrip("\n")
            + memory_start_text(manager_name(), None).rstrip("\n")     # its own newest lessons (L6)
            + knowledge_start_text(manager_name()).rstrip("\n")     # the knowledge files, no text
            + manager_checks_text(t0).rstrip("\n")         # its checks and its reports' new ones (L4)
            + packs_brief_text()            # the capability packs of its list, with their rules (R20)
            + pages_start_text(manager_name()).rstrip("\n")     # and the artifacts that it keeps
            + "\nThen call read_messages: its read is the receipt.")
        # Hidden characters go before the last mask, as in start_text: a login that one of them splits then costs only
        # itself, and not its line. But a login that itself holds one is not found once that is gone, so each login that
        # stands whole goes first, and a line with a backslash, which can hold one escaped, gets the whole mask here.
        for start, end in reversed(_mask_spans(text)):
            text = text[:start] + MASK + text[end:]
        text = "\n".join(mask_message(one) if "\\" in one else one for one in text.split("\n"))
        said, line = hidden_stripped(text, "the manager's brief")
        if line:        # the hub's output, as start_text's
            print(f"{manager_name()}: {line}", flush=True)
        return mask_message(said)


def S(props, required=()):
    """One tool's input schema. It takes exactly these fields, and `call_tool` is what refuses the rest.

    The schema used to say `additionalProperties: False` and leave the refusing to the caller's runtime. That hid
    the one failure this fleet cannot see coming: a tool's contract changes, a fleet's seeded profile still names
    the field that went, and the agent's first call dies inside its own runtime with a validation error that names
    the field and nothing else -- no hub log, no `calls` row, nothing the owner or the manager can read, and no
    hint that the instructions the agent is following are older than the tool. A field this schema does not list
    is refused here instead (`unknown_fields`), in the hub's own words and on the hub's own record. Both halves
    matter: the seeded files name no field of any tool (test_publish.ProfilesNameNoContract), and when one drifts
    anyway the agent is told what to read instead of guessing."""
    return {"type": "object", "properties": props, "required": list(required)}


STR = {"type": "string"}
TASK_ID = {"type": "string", "description": "Task id, for example T-7"}
REQUEST_ID = wakeups.REQUEST_ID         # one rule for every agent tool's request_id (wakeups.request_ref)


