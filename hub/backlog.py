# hub/backlog.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the backlog pack
# (spec A-204, "Agent Backlog & Dependency Tracker", with the builder's notes of A-205): a team's planned items between
# goals and tasks, their typed links, their sticky notices and their record; the live evaluation of each item against
# the hub's own rows; the keeper's move when an agent goes; the quiet sweep; the keeper's start line; and the three
# tools backlog_list, backlog_get and backlog_save.
#
# Who reads what (spec 6): a board is the items of one keeper. An agent writes the boards of its own reporting line
# down (manages_or_self: the manager every board, a lead its team's, an agent its own) and reads those and the items
# assigned to it (board_readable); peers never read each other's boards. A fleet-wide do_not_build item shows any
# other agent of the pack four fields only (backlog_projection). A link's target is checked when it is written and
# again when it is read (backlog_link_visible), so a target that a reader may not see shows as its ref and a coarse
# state. The texts of the record and of the notices hold refs, coarse states and agent names only, never a target's
# title or answer.
#
# Every place that evaluates an item keeps a fault to that item (spec 4.2): backlog_sweep in a savepoint of its own,
# backlog_start_text whole (it never raises inside admit_task), backlog_list and backlog_get within the caller's tier,
# backlog_save around its two advisory checks. print_fault writes nothing, so a row that stays bad keeps the hub's
# fault status until somebody repairs it, which is meant (A-205, note 6).

import datetime, json, math, re

BACKLOG_TOOLS = ("backlog_list", "backlog_get", "backlog_save")
BACKLOG_OPEN_SQL = "SELECT 1 FROM backlog_items WHERE state IN ('queued','active','parked')"   # step adds LIMIT 1
BACKLOG_LIVE = ("queued", "active", "parked")
BACKLOG_CLOSED = ("done", "dropped", "do_not_build")
BACKLOG_STATES = BACKLOG_LIVE + BACKLOG_CLOSED
BACKLOG_PRIORITIES = ("p0", "p1", "p2", "p3")
BACKLOG_VIEWS = ("ready", "attention", "active", "blocked", "queued", "parked", "do_not_build", "done", "dropped",
                 "all")
# relation -> the kinds of target that it takes (spec 3.2)
BACKLOG_RELATIONS = {"serves": ("goal",), "blocked_by": ("item", "task", "need", "goal", "duty_case"),
                     "worked_by": ("task",), "governed_by": ("standing",),
                     "ref": ("attachment", "knowledge", "duty_case", "goal", "task", "item")}
BACKLOG_PREFIX = {"goal": "G", "item": "B", "task": "T", "need": "N", "duty_case": "C", "standing": "I",
                  "attachment": "A"}
BACKLOG_TASK_FAILED = ("failed", "rejected", "canceled")
BACKLOG_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
BACKLOG_KNOWLEDGE = re.compile(r"knowledge/[A-Za-z0-9._/+-]{1,240}")
BACKLOG_TEXT_MAX = {"title": 160, "summary": 1000, "done_when": 500, "decision_reason": 500, "lane": 40, "wave": 40,
                    "wip_group": 40, "label": 160}
BACKLOG_LINKS_MAX = 25
BACKLOG_SWEEP_EVERY = 300           # seconds between two passes of backlog_sweep
TASK_ENDED_GRACE = 900              # an active item's last task completed this long ago: task_ended
BACKLOG_UNCHECKED_AFTER = 3600      # a blocking task completed this long ago and nobody checked it: blocker_unchecked
BACKLOG_DUE_SOON = 86400            # due_soon this long before due_at, as goal_sweep warns of a goal's deadline
BACKLOG_EVENTS_KEEP = 90 * 86400    # the record of a closed item keeps this long, its newest 10 always
BACKLOG_NEED_HOPS = 20
BACKLOG_START_MOST = 360            # characters of the start's line at most
BACKLOG_NEWS_MOST = 20              # keys in the manager's message at most
BACKLOG_TIME_RANGE = (946684800.0, 7258118400.0)    # 2000-01-01 to 2200-01-01 UTC: the times that backlog_time takes
BACKLOG_EPOCH_FORM = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,6})?")
# the ISO forms that backlog_time takes besides a date: the ones that Python 3.10's fromisoformat reads as 3.11 does
# hour 00-23, minute and second 00-59: 3.12 reads T24:00 as the next midnight, and 3.10 and 3.11 refuse it
BACKLOG_TIME_FORM = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ](?:[01][0-9]|2[0-3]):[0-5][0-9]"
                               r"(?::[0-5][0-9](?:\.[0-9]{3}|\.[0-9]{6})?)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?")


class BacklogFault(Exception):
    """A stored row that the evaluation cannot read (a ref of no form): the fault of that one item."""


# ---------------------------------------------------------------- who reads and writes which board (spec 6.1)

def manages_or_self(actor, target):
    """True when `actor` is the manager, `target` itself, or above `target` in its reporting line. No peers."""
    return bool(actor) and bool(target) and (actor == manager_name() or actor == target or
                                             actor in line_above(target))


def board_writable(actor, item):
    return manages_or_self(actor, item["keeper"])


def board_readable(actor, item):
    return board_writable(actor, item) or (item["assignee"] is not None and item["assignee"] == actor)


def backlog_veto(item):
    """True for a fleet-wide do_not_build item, whose four fields any agent of the pack reads."""
    return item["state"] == "do_not_build" and item["scope"] == "fleet"


def backlog_keeper_ok(name):
    """An agent that may keep a board: in the team, active, Shell box on, and no reviewer."""
    return bool(name) and name in agents() and agent_active(name) and not shell_off(name) and not is_reviewer(name)


def bref(item_id):
    return f"B-{item_id}"


def backlog_ref(kind, ref):
    """(canonical ref, its id or None) of a stored or written ref of `kind`; BacklogFault when it has no form."""
    text = str(ref or "").strip()
    if kind == "knowledge":
        if not BACKLOG_KNOWLEDGE.fullmatch(text) or ".." in text.split("/"):
            raise BacklogFault(f"knowledge ref {clip(text, 60)}")
        return text, None
    prefix = BACKLOG_PREFIX.get(kind)
    m = re.fullmatch(rf"(?:{prefix}-)?([1-9][0-9]{{0,17}})", text, re.I) if prefix else None
    if not m:
        raise BacklogFault(f"{kind} ref")
    return f"{prefix}-{int(m.group(1))}", int(m.group(1))


# ---------------------------------------------------------------- live evaluation (spec 4.1)

def backlog_ended_at(t):
    """When a task ended, NULL-safe: its delivery, else its last activity, else its start."""
    return t["delivered"] if t["delivered"] is not None else (t["last_activity"] or t["created"] or 0)


def backlog_blocker(kind, ref_id, t0):
    """(status, reason) of one blocked_by target: status cleared, blocking, blocker_failed or blocker_gone; reason
    names the failure, or "unchecked" for a completed task that nobody checked for an hour. The missing row and the
    failure come before any read of a field and before cleared. read_row only."""
    if kind == "need":
        seen, n = set(), read_row("SELECT id, answered, answered_by, replaced_by FROM needs WHERE id=?", (ref_id,))
        while n is not None and n["replaced_by"] is not None:
            if n["id"] in seen or len(seen) >= BACKLOG_NEED_HOPS:
                return "blocker_failed", "replaced_loop"
            seen.add(n["id"])
            n = read_row("SELECT id, answered, answered_by, replaced_by FROM needs WHERE id=?", (n["replaced_by"],))
        if n is None:
            return "blocker_gone", None
        if n["answered"] is None:
            return "blocking", None
        if n["answered_by"] is None or str(n["answered_by"]).startswith("P-"):
            return "cleared", None
        return "blocker_gone", None
    if kind == "task":
        t = read_row("SELECT id, owner, requester, state, accepted, delivered, last_activity, created FROM tasks "
                     "WHERE id=?", (ref_id,))
        if t is None:
            return "blocker_gone", None
        if t["state"] in BACKLOG_TASK_FAILED:
            return "blocker_failed", t["state"]
        if t["state"] == "completed" and t["accepted"] == 0:
            return "blocker_failed", "not_accepted"
        if t["state"] != "completed" or (t["accepted"] is None and t["requester"] in agents() and
                                         t["requester"] != "owner"):
            late = t["state"] == "completed" and backlog_ended_at(t) <= t0 - BACKLOG_UNCHECKED_AFTER
            return "blocking", "unchecked" if late else None
        return "cleared", None
    if kind == "item":
        b = read_row("SELECT state FROM backlog_items WHERE id=?", (ref_id,))
        if b is None:
            return "blocker_gone", None
        if b["state"] in ("dropped", "do_not_build"):
            return "blocker_failed", b["state"]
        return ("cleared", None) if b["state"] == "done" else ("blocking", None)
    if kind == "goal":
        g = read_row("SELECT state FROM goals WHERE id=?", (ref_id,))
        if g is None:
            return "blocker_gone", None
        if g["state"] == "dropped":
            return "blocker_failed", "dropped"
        return ("cleared", None) if g["state"] == "done" else ("blocking", None)
    if kind == "duty_case":
        c = read_row("SELECT state FROM duty_cases WHERE id=?", (ref_id,))
        if c is None:
            return "blocker_gone", None
        return ("cleared", None) if c["state"] == "closed" else ("blocking", None)
    raise BacklogFault(f"blocked_by {kind}")


def backlog_links_of(item_id):
    return read_rows("SELECT * FROM backlog_links WHERE item_id=? ORDER BY id", (item_id,))


def backlog_notices_of(item_id):
    return read_rows("SELECT * FROM backlog_notices WHERE item_id=? ORDER BY kind", (item_id,))


def backlog_eval(item, t0, links=None):
    """The live state of one item: {"blocking": n, "broken": n, "conds": [(key, tag)], "notices": rows}. Each key is
    the sweep's key of a condition, without the item's id. A closed item has no condition. Raises on a bad row: each
    caller keeps the fault to the item. read_row and read_rows only."""
    links = backlog_links_of(item["id"]) if links is None else links
    notices = backlog_notices_of(item["id"])
    out = {"blocking": 0, "broken": 0, "conds": [], "notices": notices}
    conds = out["conds"]
    for n in notices:
        conds.append((f"notice:{n['kind']}:{int(n['at'])}", n["kind"]))
    if item["state"] not in BACKLOG_LIVE:
        return out
    team = agents()
    open_tasks, last = 0, None
    for link in links:
        ref, ref_id = backlog_ref(link["target_kind"], link["target_ref"])
        if link["relation"] == "blocked_by":
            status, reason = backlog_blocker(link["target_kind"], ref_id, t0)
            if status == "blocking":
                out["blocking"] += 1
                if reason == "unchecked":
                    conds.append((f"blocker_unchecked:{ref_id}", f"blocker_unchecked {ref}"))
            elif status == "blocker_failed":
                out["broken"] += 1
                conds.append((f"blocker_failed:{link['target_kind']}:{ref}:{reason}", f"blocker_failed {ref}"))
            elif status == "blocker_gone":
                out["broken"] += 1
                conds.append((f"blocker_gone:{link['target_kind']}:{ref}", f"blocker_gone {ref}"))
        elif link["relation"] == "worked_by":
            t = read_row("SELECT id, state, accepted, delivered, last_activity, created FROM tasks WHERE id=?",
                         (ref_id,))
            if t is not None and t["state"] not in TERMINAL:
                open_tasks += 1
            if last is None or ref_id > last[0]:
                last = (ref_id, t)
        elif link["relation"] == "serves":
            g = read_row("SELECT state FROM goals WHERE id=?", (ref_id,))
            if g is not None and g["state"] != "active":
                conds.append((f"goal_changed:{ref_id}:{g['state']}", f"goal_{g['state']} {ref}"))
    if item["state"] == "active" and open_tasks == 0 and last is not None:
        tid, t = last
        if t is None or t["state"] in BACKLOG_TASK_FAILED or t["accepted"] == 0:
            conds.append((f"task_failed:{tid}", f"task_failed T-{tid}"))
        elif t["state"] == "completed" and backlog_ended_at(t) <= t0 - TASK_ENDED_GRACE:
            conds.append((f"task_ended:{tid}", f"task_ended T-{tid}"))
    due, recheck = item["due_at"], item["recheck_at"]
    if due is not None and t0 < due <= t0 + BACKLOG_DUE_SOON:
        conds.append((f"due_soon:{int(due)}", "due_soon"))
    if due is not None and due <= t0:
        conds.append((f"overdue:{int(due)}", "overdue"))
    if recheck is not None and recheck <= t0:
        conds.append((f"recheck_due:{int(recheck)}", "recheck_due"))
    keeper, assignee = item["keeper"], item["assignee"]
    if keeper not in team:
        conds.append(("keeper_missing", "keeper_missing"))
    elif not agent_active(keeper):
        conds.append(("keeper_inactive", "keeper_inactive"))
    if assignee is not None:
        why = ("missing" if assignee not in team else
               "inactive" if not agent_active(assignee) and item["state"] in ("queued", "active") else
               "outside_team" if not (assignee == keeper or keeper == manager_name() or may_give(keeper, assignee) or
                                      keeper in line_above(assignee)) else None)
        if why:
            conds.append((f"assignee_{why}", f"assignee_{why}"))
    return out


def backlog_blocked(item, ev):
    """True for a queued item with a blocker that has not cleared (spec: `blocked` is derived)."""
    return item["state"] == "queued" and (ev["blocking"] > 0 or ev["broken"] > 0)


def backlog_any_open():
    return read_row(BACKLOG_OPEN_SQL + " LIMIT 1") is not None


def backlog_kept(agent):
    """True when the agent keeps a live item: its sessions list the pack from their start (auto_packs)."""
    return read_row("SELECT 1 FROM backlog_items WHERE keeper=? AND state IN ('queued','active','parked') LIMIT 1",
                    (agent,)) is not None


# ---------------------------------------------------------------- what a reader sees of a link's target (spec 6.2)

def backlog_task_visible(agent, tid, context):
    """The task row as this session may read it (w1_seal), or None: named_task, and its owner or its requester in the
    reader's own line down."""
    t = w1_seal(named_task(agent, tid), agent, context)
    if t is None or not (manages_or_self(agent, t["owner"]) or manages_or_self(agent, t["requester"])):
        return None
    return t


class BacklogReader:
    """What one tool call reads of the targets: the caller, its context, and the knowledge files that it may use,
    read once for the whole call (KnowledgeUnread: None, so a knowledge link is unverified)."""

    def __init__(self, agent, context):
        self.agent, self.context, self._knowledge = agent, context, False
        self.manager = agent == manager_name()

    def knowledge(self):
        if self._knowledge is False:
            try:
                self._knowledge = {k["path"] for k in knowledge_usable(self.agent)}
            except KnowledgeUnread:
                self._knowledge = None
        return self._knowledge

    def target(self, kind, ref, ref_id):
        """(visible, row or None, gone): whether this reader may see the target, its row, and True for no row."""
        agent = self.agent
        if kind == "task":
            raw = read_row("SELECT id FROM tasks WHERE id=?", (ref_id,))
            t = backlog_task_visible(agent, ref_id, self.context) if raw else None
            return t is not None, t, raw is None
        if kind == "item":
            b = read_row("SELECT * FROM backlog_items WHERE id=?", (ref_id,))
            return b is not None and board_readable(agent, b), b, b is None
        if kind == "goal":
            g = read_row("SELECT id, title, state FROM goals WHERE id=?", (ref_id,))
            return g is not None and self.manager, g, g is None
        if kind == "need":
            n = read_row("SELECT id, by, answered, answered_by, replaced_by, conversation, secret, question FROM needs "
                         "WHERE id=?", (ref_id,))
            if n is None:
                return False, None, True
            if self.manager:
                return True, n, False
            if n["conversation"] is not None or n["secret"] is not None:
                return False, n, False
            if manages_or_self(agent, n["by"]):
                return True, n, False
            qu = read_row("SELECT task FROM questions WHERE id=?", (n["question"],)) if n["question"] else None
            return bool(qu and qu["task"] and backlog_task_visible(agent, qu["task"], self.context)), n, False
        if kind == "duty_case":
            c = read_row("SELECT c.id, c.title, c.state, r.agent, r.person FROM duty_cases c JOIN responsibilities r "
                         "ON r.id=c.responsibility WHERE c.id=?", (ref_id,))
            if c is None:
                return False, None, read_row("SELECT 1 FROM duty_cases WHERE id=?", (ref_id,)) is None
            return c["person"] is None and manages_or_self(agent, c["agent"]), c, False
        if kind == "standing":
            s = read_row("SELECT id, agent, scope, only_for, words, author_kind, conversation, ended FROM standing "
                         "WHERE id=?", (ref_id,))
            if s is None:
                return False, None, True
            ok = s["conversation"] is None and s["author_kind"] != "person" and (
                self.manager or manages_or_self(agent, s["agent"]) or
                (s["scope"] == "team" and s["agent"] in line_above(agent) and standing_named(s, agent)))
            return ok, s, False
        if kind == "attachment":
            row = read_row("SELECT * FROM attachments WHERE id=?", (ref_id,))
            if row is None:
                return False, None, True
            ok = row["cm"] is None and owner_file_refused(agent, ref_id, row, task=context_task(self.context),
                                                          contact=False, closed=False) is None
            return ok, row, False
        if kind == "knowledge":
            usable = self.knowledge()
            if usable is None:
                return None, None, False        # unverified
            return ref in usable or ref[len("knowledge/"):] in usable, None, False
        raise BacklogFault(kind)

    def line(self, link, t0):
        """One link as this reader sees it now: full where it may read the target, else its ref and a coarse state."""
        kind = link["target_kind"]
        ref, ref_id = backlog_ref(kind, link["target_ref"])
        head = f"{link['relation']} {ref}"
        if kind == "knowledge":
            ok, _, _ = self.target(kind, ref, ref_id)
            return head + ("" if ok else " [unverified]" if ok is None else " [redacted]")
        ok, row, gone = self.target(kind, ref, ref_id)
        if gone:
            return head + " [missing]"
        if kind == "need":
            if not ok:
                return head + " [redacted]"
            state = "open" if row["answered"] is None else "answered"
            return head + f" [{state}]" + (f" -> N-{row['replaced_by']}" if row["replaced_by"] else "")
        if kind == "task":
            if not ok:
                raw = read_row("SELECT state FROM tasks WHERE id=?", (ref_id,))
                return head + f" [{raw['state'] if raw else 'missing'}, redacted]"
            acc = {None: "pending", 0: "no"}.get(row["accepted"], "yes")
            return head + f" [{row['state']}, accepted={acc}] {clip(row['title'], 80)}"
        if kind == "item":
            if not ok:
                return head + f" [{row['state']}, redacted]"
            return head + f" [{row['priority']} {row['state']}] {clip(row['title'], 80)}"
        if kind == "goal":
            return head + f" [{row['state']}]" + (f" {clip(row['title'], 80)}" if ok else "")
        if kind == "duty_case":
            return head + f" [{row['state']}]" + (f" {clip(row['title'], 80)}" if ok else "")
        if kind == "standing":
            if not ok:
                return head + " [redacted]"
            return head + f" [{'ended' if row['ended'] else 'active'}] {clip(row['words'], 120)}"
        if kind == "attachment":
            return head + (f" {clip(row['name'], 80)}" if ok else "")
        return head


# ---------------------------------------------------------------- rows: record, notices, moves

def backlog_event(item_id, by, kind, detail, t0):
    """Inside a transaction: one entry of an item's record. detail holds refs, states and agent names only."""
    in_transaction("backlog_event")
    DB.execute("INSERT INTO backlog_events(item_id,at,by,kind,detail) VALUES(?,?,?,?,?)",
               (item_id, t0, by, kind, clip(detail, 300)))


def backlog_notice(item_id, kind, detail, t0):
    """Inside a transaction: a sticky notice, once per item and kind; a second one takes its place with its time."""
    in_transaction("backlog_notice")
    DB.execute("INSERT INTO backlog_notices(item_id,kind,detail,at) VALUES(?,?,?,?) ON CONFLICT(item_id, kind) DO "
               "UPDATE SET detail=excluded.detail, at=excluded.at", (item_id, kind, clip(detail, 300), t0))


def backlog_free_slug(slug, item_id, taken):
    """The slug, or -<id>, -<id>-2 and on, cut to 64 characters, that `taken` does not hold yet."""
    new, more = slug, 1
    while new in taken:
        suffix = f"-{item_id}" + (f"-{more}" if more > 1 else "")
        new = slug[:64 - len(suffix)] + suffix
        more += 1
    return new


def backlog_taken(receiver, but=None):
    """(live slugs, active wip groups) of a keeper's board, without item `but`. Inside a transaction."""
    rows = DB.execute("SELECT id, slug, state, wip_group FROM backlog_items WHERE keeper=? AND id IS NOT ?",
                      (receiver, but)).fetchall()
    return ({r["slug"] for r in rows if r["slug"] is not None and r["state"] not in ("done", "dropped")},
            {r["wip_group"] for r in rows if r["state"] == "active" and r["wip_group"]})


def backlog_land(row, receiver, slug, state, taken_slugs, taken_wip, from_agent, by, t0, why):
    """Inside a transaction: item `row` moves to `receiver`'s board with `slug` and `state` as they will be, never
    refused: a slug that the board holds takes -<id>, and an active item whose wip group is active there goes back to
    queued, with its worked_by links and a wip_conflict notice. Returns (slug, state) as written."""
    in_transaction("backlog_land")
    if slug is not None and state not in ("done", "dropped"):
        slug = backlog_free_slug(slug, row["id"], taken_slugs)
        taken_slugs.add(slug)
    if state == "active" and row["wip_group"]:
        if row["wip_group"] in taken_wip:
            state = "queued"
            backlog_notice(row["id"], "wip_conflict", f"Demoted on handover from {from_agent}: wip_group "
                                                      f"'{row['wip_group']}' active on {receiver}", t0)
            backlog_event(row["id"], by, "wip_demoted", f"active -> queued on {receiver}", t0)
        else:
            taken_wip.add(row["wip_group"])
    DB.execute("UPDATE backlog_items SET keeper=?, slug=?, state=?, revision=revision+1, updated=?, updated_by=? "
               "WHERE id=?", (receiver, slug, state, t0, by, row["id"]))
    if state in BACKLOG_LIVE:
        backlog_notice(row["id"], "keeper_changed", why, t0)
    backlog_event(row["id"], by, "keeper_transferred", f"{from_agent} -> {receiver}", t0)
    return slug, state


def backlog_move_keeper(agent, above, t0):
    """Inside remove_rows' transaction (spec 4.3): every item that the removed agent keeps, open or closed, goes to the
    first agent up its line that may keep a board (backlog_keeper_ok), else the manager; a slug or a wip group that the
    receiver holds never fails the removal (backlog_land). With nobody to receive them, they stay under its spent name
    with no slug, the open ones parked. Then each item assigned to it: an open one loses its assignee with an
    assignee_gone notice, a closed one keeps the spent name. Never raises IntegrityError, so free_name never gives a
    new agent of that name the old rows."""
    in_transaction("backlog_move_keeper")
    mgr = manager_name()
    candidates = (([above] + line_above(above)) if above else []) + [mgr]
    seen, receiver = set(), None
    for c in candidates:
        if not c or c == agent or c in seen:
            continue
        seen.add(c)
        if backlog_keeper_ok(c):
            receiver = c
            break
    if receiver is None and mgr and mgr != agent and mgr in agents():
        receiver = mgr
    spent = spent_name(agent, t0)
    owned = DB.execute("SELECT * FROM backlog_items WHERE keeper=? ORDER BY id", (agent,)).fetchall()
    if owned and receiver is None:
        DB.execute("UPDATE backlog_items SET keeper=?, slug=NULL, state=CASE WHEN state IN ('queued','active') THEN "
                   "'parked' ELSE state END, revision=revision+1, updated=?, updated_by='Fleet' WHERE keeper=?",
                   (spent, t0, agent))
    elif owned:
        taken_slugs, taken_wip = backlog_taken(receiver)
        for row in owned:
            backlog_land(row, receiver, row["slug"], row["state"], taken_slugs, taken_wip, agent, "Fleet", t0,
                         f"Inherited from removed agent {agent}")
    for row in DB.execute("SELECT id, state FROM backlog_items WHERE assignee=?", (agent,)).fetchall():
        if row["state"] in BACKLOG_LIVE:
            DB.execute("UPDATE backlog_items SET assignee=NULL, revision=revision+1, updated=? WHERE id=?",
                       (t0, row["id"]))
            backlog_notice(row["id"], "assignee_gone", f"Assignee {agent} removed", t0)
            backlog_event(row["id"], "Fleet", "assignee_removed", agent, t0)
        else:
            DB.execute("UPDATE backlog_items SET assignee=? WHERE id=?", (spent, row["id"]))


# ---------------------------------------------------------------- the sweep (spec 4.4)

def backlog_sweep(t0):
    """Each BACKLOG_SWEEP_EVERY while an item is open (tick's `when`, read again first: with no open item it returns
    at once): one pass over every open item in one transaction, each item in a savepoint of its own, under the LOCK
    that tick_slice holds; the throttle's stamp commits first, so a fault cannot take it back. It keeps had_blocker both ways (1 -> 0 writes a now_ready notice), prunes old records once a day, and sends
    the manager one quiet message of the keys that are new since the last pass. A seed after a restore takes the keys
    as seen, with no message. It opens no task and writes to no lead."""
    if not db_read_one(BACKLOG_OPEN_SQL + ' LIMIT 1'):
        return
    seed = db_read_one("SELECT v FROM kv WHERE k='backlog_sweep_seed'")
    last = db_read_one("SELECT v FROM kv WHERE k='backlog_sweep_at'")
    if not seed and last and t0 - float(last["v"]) < BACKLOG_SWEEP_EVERY:
        return
    kv_set("backlog_sweep_at", t0)          # quiet by its _sweep_at name, and committed before the pass
    keys, keepers = [], {}
    with area("quiet"), transaction():
        items = DB.execute("SELECT * FROM backlog_items WHERE state IN ('queued','active','parked') ORDER BY id"
                           ).fetchall()
        for item in items:
            keepers[item["id"]] = item["keeper"]
            item_keys = []
            try:
                with transaction():
                    ev = backlog_eval(item, t0)
                    blocked = ev["blocking"] > 0 or ev["broken"] > 0
                    if item["state"] == "queued" and ev["blocking"] > 0 and not item["had_blocker"]:
                        DB.execute("UPDATE backlog_items SET had_blocker=1 WHERE id=?", (item["id"],))
                    elif item["state"] == "queued" and not blocked and item["had_blocker"]:
                        DB.execute("UPDATE backlog_items SET had_blocker=0 WHERE id=?", (item["id"],))
                        backlog_notice(item["id"], "now_ready", "All blockers cleared", t0)
                        ev = backlog_eval(item, t0)
                    elif item["state"] != "queued" and item["had_blocker"]:     # it left queued another way
                        DB.execute("UPDATE backlog_items SET had_blocker=0 WHERE id=?", (item["id"],))
                    item_keys = [f"{item['id']}:{key}" for key, _tag in ev["conds"]]
            except Exception as e:
                print_fault()
                item_keys = [f"{item['id']}:sweep_fault:{type(e).__name__}"]
            keys.extend(item_keys)
        if t0 - float(kv_get("backlog_pruned_at") or 0) >= 86400:
            DB.execute("DELETE FROM backlog_events WHERE at<? AND item_id IN (SELECT id FROM backlog_items WHERE state "
                       "IN ('done','dropped','do_not_build')) AND id NOT IN (SELECT e.id FROM backlog_events e WHERE "
                       "e.item_id=backlog_events.item_id ORDER BY e.id DESC LIMIT 10)",
                       (t0 - BACKLOG_EVENTS_KEEP,))
            kv_set_rows("backlog_pruned_at", t0)
        keys = sorted(set(keys))
        old = set(filter(None, (kv_get("backlog_sweep_seen") or "").split(",")))
        kv_set_rows("backlog_sweep_seen", ",".join(keys) or None)
        if kv_get("backlog_sweep_seed"):
            kv_set_rows("backlog_sweep_seed", None)
            return
        # the manager's message in the same transaction as the keys that it takes as seen (spec 4.4): a stop between
        # the two loses neither
        new_keys = sorted(set(keys) - old)
        mgr = manager_name()
        if not new_keys or not mgr:
            return
        groups = {}
        for key in new_keys[:BACKLOG_NEWS_MOST]:
            item_id, rest = key.split(":", 1)
            groups.setdefault(keepers.get(int(item_id), "?"), []).append(f"B-{item_id} {rest}")
        lines = [f"- {keeper}: " + ", ".join(said) for keeper, said in sorted(groups.items())]
        if len(new_keys) > BACKLOG_NEWS_MOST:
            lines.append(f"+{len(new_keys) - BACKLOG_NEWS_MOST} more")
        emit(mgr, "say", "[hub] Backlog: new attention items.\n" + "\n".join(lines) +
             "\nCall backlog_list(view='attention'), and change an item with backlog_save (or use call_capability if "
             "the backlog pack is not listed yet).",
             extra=LATER_SAY)


def backlog_restored():
    """At a start after a restore (http_server.main): the next pass takes the restored keys as seen, with no message;
    with no open item, the seed and the seen keys go."""
    if backlog_any_open():
        kv_set("backlog_sweep_seed", "1")
    else:
        kv_set("backlog_sweep_seed", None)
        kv_set("backlog_sweep_seen", None)


# ---------------------------------------------------------------- the start's line (spec 4.5)

def backlog_start_text(agent):
    """The keeper's own items that need it, as ids and tags only, for the block of a start; "" when none does. Reads
    only (admit_task's transaction), and never raises."""
    try:
        t0, said = now(), []
        for item in read_rows("SELECT * FROM backlog_items WHERE keeper=? AND state IN ('queued','active','parked') "
                              "ORDER BY id", (agent,)):
            try:
                tags = sorted({tag.split(" ")[0] for _key, tag in backlog_eval(item, t0)["conds"]})
            except Exception as e:
                print_fault()
                tags = [f"sweep_fault:{type(e).__name__}"]
            if tags:
                said.append(f"{bref(item['id'])} {' '.join(tags)}")
        if not said:
            return ""
        tail = " Call backlog_list(view='attention')."
        head = f"BACKLOG ATTENTION ({len(said)}): "
        body = ", ".join(said)
        room = BACKLOG_START_MOST - len(head) - len(tail) - 1
        if len(body) > room:
            body = body[:room - 4].rsplit(",", 1)[0] + ", ..."
        return "\n" + head + body + "." + tail + "\n"
    except Exception:
        print_fault()
        return ""


# ---------------------------------------------------------------- reading items for a tool

def backlog_item_ref(agent, value):
    """The item row that a caller names by B-<id>, a number or a slug, or ToolError "No such item": a slug resolves on
    the caller's own board first, then on the boards that it reads when that is one item; never to a fleet veto that
    it does not read. A number resolves for a reader, and for a fleet veto (its projection)."""
    text = str(value if value is not None else "").strip()
    m = re.fullmatch(r"(?:B-)?([1-9][0-9]{0,17})", text, re.I)
    if m:
        row = read_row("SELECT * FROM backlog_items WHERE id=?", (int(m.group(1)),))
        if row is not None and (board_readable(agent, row) or backlog_veto(row)):
            return row
        raise ToolError(f"No such item {clip(text, 40)}.")
    if BACKLOG_SLUG.fullmatch(text):
        rows = read_rows("SELECT * FROM backlog_items WHERE slug=? ORDER BY state IN ('done','dropped'), id DESC",
                         (text,))
        own = [r for r in rows if r["keeper"] == agent]
        if own:
            return own[0]
        readable = [r for r in rows if board_readable(agent, r) and r["state"] not in ("done", "dropped")]
        if len(readable) == 1:
            return readable[0]
    raise ToolError(f"No such item {clip(text, 40)}.")


def backlog_projection(item):
    """The four fields of a fleet veto for an agent that does not read its board: id, title, reason, governed_by."""
    steer = [r["target_ref"] for r in read_rows("SELECT target_ref FROM backlog_links WHERE item_id=? AND "
                                                "relation='governed_by' ORDER BY id", (item["id"],))]
    return (f"{bref(item['id'])} [do_not_build fleet] {clip(item['title'], 160)} — {clip(item['decision_reason'], 300)}"
            + (f" (governed_by {', '.join(steer)})" if steer else ""))


def backlog_line(item, ev, fault=None):
    """One item of backlog_list, for a reader of its board."""
    state = "blocked" if ev is not None and backlog_blocked(item, ev) else item["state"]
    who = item["keeper"] + (f"->{item['assignee']}" if item["assignee"] else "")
    if item["assignee"] and active_limit(item["assignee"], "primary"):
        who += " (at limit)"
    where = "/".join(x for x in (item["lane"], item["wave"]) if x)
    tags = sorted({tag for _key, tag in ev["conds"]}) if ev is not None else []
    if fault:
        tags = [f"[⚠️sweep_fault:{fault}]"]
    return (f"{bref(item['id'])} [{item['priority']} {state}{' fleet' if item['scope'] == 'fleet' else ''}] "
            f"{clip(item['title'], 70)} — {who}" + (f" {where}" if where else "")
            + (f" due {backlog_when(item['due_at'])}" if item["due_at"] is not None and item["state"] in BACKLOG_LIVE
               else "")
            + (" " + " ".join(tags) if tags else ""))


def backlog_wip_busy(item, cache):
    if not item["wip_group"]:
        return False
    key = (item["keeper"], item["wip_group"])
    if key not in cache:
        cache[key] = {r["id"] for r in read_rows("SELECT id FROM backlog_items WHERE keeper=? AND wip_group=? AND "
                                                 "state='active'", key)}
    return bool(cache[key] - {item["id"]})


def backlog_utf8(a, cleaned=()):
    """ToolError when a caller value holds a string that no UTF-8 text can hold (a lone surrogate such as "\\ud800",
    which JSON can carry): stored as given, it raised UnicodeEncodeError in command_digest. The text fields in
    `cleaned`, and a link's label, are not refused: hidden_gone cleans them. The field is named, never its value."""
    for k, v in a.items():
        if k in cleaned:
            continue
        todo = [v]
        while todo:
            x = todo.pop()
            if isinstance(x, dict):
                todo.extend(y for n, y in x.items() if not (n == "label" and k in ("add_links", "remove_links")))
                todo.extend(x)
            elif isinstance(x, list):
                todo.extend(x)
            elif isinstance(x, str):
                try:
                    x.encode()
                except UnicodeEncodeError:
                    raise ToolError(f"{clip(str(k).encode('ascii', 'replace').decode(), 40)} holds a character that "
                                    "is not text.")


def t_backlog_list(agent, a):
    """backlog_list: the items that the caller reads, in one view, with filters; fleet vetoes after them.

    query, lane, wave and wip_group are cleaned (told=False) and folded as backlog_fields stores them; a strip fault
    refuses the call with hidden.WITHHELD, as it refuses a save. A query that cleans to "" becomes no query, so the
    view defaults to ready. A missing or raw "" keeper, assignee, lane, wave or wip_group is no filter; a non-string
    filter is compared as its string. Every filter is trimmed, and lane, wave and wip_group are also cleaned and
    folded first; the comparison is then exact, case kept. A non-empty filter that cleans or trims to "" still
    filters on "": lane, wave and wip_group (NOT NULL DEFAULT '') then match the items stored with "" and no other,
    while a keeper or assignee of only spaces matches nothing (a keeper is never "", an unassigned item holds NULL).
    The query is lowercased and matched as a part of a readable item's title, summary, lane, wave, decision_reason
    or slug; a fleet veto that the caller cannot read matches it on title and decision_reason only. A folded query
    does not match a summary that kept a double space (summaries are stripped, not folded). limit and offset are
    clamped, not refused: limit 1 to 50, and 0, "" or none gives 25; offset below 0 gives 0."""
    t0, context = now(), getattr(CALL, "context", None)
    seek = ("query", "lane", "wave", "wip_group")      # cleaned and folded as backlog_fields stores them, not refused
    backlog_utf8(a, seek)
    given = {k for k in ("keeper", "assignee", "lane", "wave", "wip_group") if a.get(k) not in (None, "")}
    a = dict(a, **{k: " ".join(hidden_gone(str(a[k]), agent, f"backlog_list {k}", told=False).split())
                   for k in seek if a.get(k) not in (None, "")})
    query = str(a.get("query") or "").lower()
    view = a.get("view") or ("all" if query else "ready")
    if view not in BACKLOG_VIEWS:
        raise ToolError("view must be one of " + ", ".join(BACKLOG_VIEWS) + ".")
    try:
        limit = min(50, max(1, int(a.get("limit") or 25)))
        offset = max(0, int(a.get("offset") or 0))
    except (TypeError, ValueError, OverflowError):
        raise ToolError("limit and offset are numbers.")
    filters = {k: str(a[k]).strip() for k in given}     # trimmed: one that cleans or trims to "" filters on ""
    unassigned, affects = bool(a.get("unassigned")), str(a.get("affects") or "").strip()
    private = bool(filters or unassigned or affects)
    linked = None
    if affects:
        linked = backlog_affects(agent, affects, context)
        if linked is None:
            return f"Backlog view={view}: 0 items."
    if agent == manager_name():
        rows = read_rows("SELECT * FROM backlog_items ORDER BY id")
    else:
        boards = [agent] + team_below(agent)
        rows = read_rows(f"SELECT * FROM backlog_items WHERE keeper IN ({','.join('?' * len(boards))}) OR assignee=? "
                         f"OR (scope='fleet' AND state='do_not_build') ORDER BY id", (*boards, agent))
    readable, vetoes, counts, busy = [], [], {}, {}
    for item in rows:
        if not board_readable(agent, item):
            if backlog_veto(item) and view in ("do_not_build", "all") and not private and \
                    (not query or query in item["title"].lower() or query in item["decision_reason"].lower()):
                try:            # a fault keeps the reader's tier: the four fields and the tag
                    backlog_eval(item, t0)
                    vetoes.append((item, None))
                except Exception as e:
                    print_fault()
                    vetoes.append((item, type(e).__name__))
            continue
        if any(item[k] != v for k, v in filters.items()) or (unassigned and item["assignee"] is not None) or \
                (linked is not None and item["id"] not in linked):
            continue
        if query and not any(query in str(item[k] or "").lower()
                             for k in ("title", "summary", "lane", "wave", "decision_reason", "slug")):
            continue
        ev, fault = None, None
        try:
            ev = backlog_eval(item, t0)
        except Exception as e:
            print_fault()
            fault = type(e).__name__
        blocked = ev is not None and backlog_blocked(item, ev)
        counts[item["state"]] = counts.get(item["state"], 0) + 1
        if blocked:
            counts["blocked"] = counts.get("blocked", 0) + 1
        attention = fault is not None or (ev is not None and item["state"] in BACKLOG_LIVE and bool(ev["conds"]))
        shown = {"ready": item["state"] == "queued" and ev is not None and not blocked,
                 "blocked": blocked, "attention": attention, "all": True}.get(view, item["state"] == view)
        if fault is not None and view in ("ready", "blocked"):
            shown = item["state"] == "queued"
        # only on a board that the caller writes: an assignee does not learn of an active item that it cannot read
        if shown and a.get("exclude_wip_busy") and board_writable(agent, item) and backlog_wip_busy(item, busy):
            shown = False
        if shown:
            readable.append((item, ev, fault))
    order = {p: i for i, p in enumerate(BACKLOG_PRIORITIES)}
    readable.sort(key=lambda x: (order.get(x[0]["priority"], 9), x[0]["due_at"] is None, x[0]["due_at"] or 0,
                                 x[0]["id"]))
    lines = [backlog_line(item, ev, fault) for item, ev, fault in readable] + \
        [backlog_projection(item) + (f" [⚠️sweep_fault:{fault}]" if fault else "")
         for item, fault in sorted(vetoes, key=lambda x: x[0]["id"])]
    total = len(lines)
    lines = lines[offset:offset + limit]
    head = (f"Backlog view={view}: {len(lines)} of {total} shown"
            + (" (" + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + ")" if counts else "")
            + (f", fleet_vetoes: {len(vetoes)}" if vetoes else "") + ".")
    if total > offset + limit:
        head += f" More with offset={offset + limit}."
    return "\n".join([head] + lines)


def backlog_affects(agent, ref, context):
    """The ids of the items with any link to `ref`, or None when the caller may not see that target (no oracle)."""
    text = ref.strip()
    reader = BacklogReader(agent, context)
    kind = next((k for k, p in BACKLOG_PREFIX.items() if re.fullmatch(rf"{p}-[1-9][0-9]{{0,17}}", text, re.I)), None)
    if kind is None and text.startswith("knowledge/"):
        kind = "knowledge"
    try:
        if kind is None:
            item = backlog_item_ref(agent, text)
            kind, text = "item", bref(item["id"])
        canon, ref_id = backlog_ref(kind, text)
        ok, _row, _gone = reader.target(kind, canon, ref_id)
    except (ToolError, BacklogFault):
        return None
    if not ok:
        return None
    return {r["item_id"] for r in read_rows("SELECT item_id FROM backlog_links WHERE target_kind=? AND target_ref=?",
                                            (kind, canon))}


def t_backlog_get(agent, a):
    """backlog_get: one item whole, with its live links as the caller may see them, or a fleet veto's four fields."""
    t0, context = now(), getattr(CALL, "context", None)
    backlog_utf8(a)
    item = backlog_item_ref(agent, a.get("id"))
    if not board_readable(agent, item):
        try:
            backlog_eval(item, t0)
            cond = ""
        except Exception as e:
            print_fault()
            cond = f"\nCondition: sweep_fault:{type(e).__name__}"
        return backlog_projection(item) + cond
    out = [f"{bref(item['id'])} revision {item['revision']} [{item['priority']} {item['state']}"
           f"{' fleet' if item['scope'] == 'fleet' else ''}] {item['title']}",
           f"keeper: {item['keeper']}; assignee: {item['assignee'] or 'none'}"
           + (" (at limit)" if item["assignee"] and active_limit(item["assignee"], "primary") else "")]
    for k in ("slug", "lane", "wave", "wip_group"):
        if item[k]:
            out.append(f"{k}: {item[k]}")
    for k in ("due_at", "recheck_at"):
        if item[k] is not None:
            out.append(f"{k}: {backlog_when(item[k])}")
    for k in ("summary", "done_when", "decision_reason"):
        if item[k]:
            out.append(f"{k}: {item[k]}")
    links = backlog_links_of(item["id"])
    try:
        ev = backlog_eval(item, t0, links)
        reader = BacklogReader(agent, context)
        state = "blocked" if backlog_blocked(item, ev) else item["state"]
        out.append(f"Condition: {state}" + "".join(f"; {tag}" for _key, tag in ev["conds"] if not
                                                    _key.startswith("notice:")))
        out += [f"notice {n['kind']}: {n['detail']}" for n in ev["notices"]]
        out += ["link " + reader.line(link, t0) for link in links]
        down = read_rows("SELECT DISTINCT b.* FROM backlog_links l JOIN backlog_items b ON b.id=l.item_id WHERE "
                         "l.relation='blocked_by' AND l.target_kind='item' AND l.target_ref=? ORDER BY b.id",
                         (bref(item["id"]),))
        seen = [d for d in down if board_readable(agent, d)]
        if down:
            out.append("unblocks: " + (", ".join(f"{bref(d['id'])} [{d['state']}]" for d in seen) or "none of yours")
                       + (f" +{len(down) - len(seen)} other board item(s)" if len(down) > len(seen) else ""))
    except Exception as e:
        print_fault()
        out.append(f"Condition: sweep_fault:{type(e).__name__}")
        out += [f"notice {n['kind']}: {n['detail']}" for n in backlog_notices_of(item["id"])]
        out += [f"link {link['relation']} {link['target_kind']} {clip(link['target_ref'], 80)}" for link in links]
    events = read_rows("SELECT * FROM backlog_events WHERE item_id=? ORDER BY id DESC LIMIT 10", (item["id"],))
    total = read_row("SELECT COUNT(*) n FROM backlog_events WHERE item_id=?", (item["id"],))["n"]
    out.append(f"record ({total}):")
    out += [f"  {backlog_when(e['at'])} {e['by']} {e['kind']}: {e['detail']}" for e in events]
    return "\n".join(out)


# ---------------------------------------------------------------- backlog_save

def backlog_time(value, field):
    """Epoch seconds of an ISO date or time (naive in the fleet's zone, as parse_wake reads it) or a number; None for
    "" (clears). A past time is allowed: an overdue item is still an item. Only the forms of BACKLOG_TIME_FORM, so
    every Python reads one text the same way (fromisoformat takes more forms from 3.11), and only between the years
    2000 and 2199 (BACKLOG_TIME_RANGE), so no stored time is one that goal_time cannot render."""
    if value in ("", None):
        return None
    words = (f"{field} must be an ISO date or time between the years 2000 and 2199, for example 2026-12-20 or "
             f"2026-12-20T09:00, a number of epoch seconds, or \"\" to clear it.")
    _, hour, zone = goal_settings()
    text = str(value).strip()
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            at = float(value)
        elif BACKLOG_EPOCH_FORM.fullmatch(text):
            at = float(text)
        elif re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):    # ASCII digits only, as BACKLOG_TIME_FORM
            at = datetime.datetime.fromisoformat(text).replace(hour=hour, tzinfo=zone).timestamp()
        elif BACKLOG_TIME_FORM.fullmatch(text):
            t = datetime.datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
            at = (t if t.tzinfo else t.replace(tzinfo=zone)).timestamp()
        else:
            raise ToolError(words)
    except (ValueError, OverflowError, OSError):
        raise ToolError(words)
    if not (math.isfinite(at) and BACKLOG_TIME_RANGE[0] <= at < BACKLOG_TIME_RANGE[1]):
        raise ToolError(words)
    return at


def backlog_when(ts):
    """goal_time of a stored time, or its number where goal_time cannot render it (a row from before the range of
    backlog_time): a list or a get never fails on one item's clock."""
    try:
        return goal_time(ts)
    except (ValueError, OverflowError, OSError, TypeError):
        return f"epoch {ts!r}"


def backlog_fields(agent, a):
    """The checked fields of a backlog_save call, as its record keeps them (agent_write), or ToolError."""
    f = {}
    for k, most in BACKLOG_TEXT_MAX.items():
        if k == "label" or a.get(k) is None:
            continue
        text = hidden_gone(str(a[k]), agent, f"backlog {k}", told=False)    # stored: no count line; the limit
        text = " ".join(text.split()) if k != "summary" else text.strip()   # is on the cleaned value
        if len(text) > most:
            raise ToolError(f"{k} is at most {most} characters.")
        f[k] = text
    if "title" in f and not f["title"]:
        raise ToolError("title cannot be empty.")
    if a.get("slug") is not None:
        slug = str(a["slug"]).strip().lower()
        if slug and not BACKLOG_SLUG.fullmatch(slug):
            raise ToolError("slug is a-z, 0-9 and -, at most 64 characters, starting with a letter or digit.")
        f["slug"] = slug or None
    for k, allowed in (("state", BACKLOG_STATES), ("priority", BACKLOG_PRIORITIES), ("scope", ("board", "fleet"))):
        if a.get(k) is not None:
            if a[k] not in allowed:
                raise ToolError(f"{k} must be one of " + ", ".join(allowed) + ".")
            f[k] = a[k]
    for k in ("keeper", "assignee"):
        if a.get(k) is not None:
            f[k] = str(a[k]).strip() or None
    for k in ("due_at", "recheck_at"):
        if k in a:
            f[k] = backlog_time(a[k], k)
    if a.get("worked_by") not in (None, ""):
        try:
            f["worked_by"] = backlog_ref("task", a["worked_by"])[0]
        except BacklogFault:
            raise ToolError("worked_by is a task id, for example T-7.")
    for k in ("add_links", "remove_links"):
        links = a.get(k)
        if links in (None, []):
            continue
        if not isinstance(links, list) or len(links) > BACKLOG_LINKS_MAX:
            raise ToolError(f"{k} is a list of at most {BACKLOG_LINKS_MAX} links.")
        f[k] = []
        for link in links:
            if not isinstance(link, dict):
                raise ToolError(f"Each of {k} is an object with relation, kind and ref.")
            relation, kind = link.get("relation"), link.get("kind")
            if not isinstance(relation, str) or not isinstance(kind, str):     # before the lookup: a list or an
                raise ToolError("A link's relation and kind are words. Relations: " +   # object is no dict key
                                ", ".join(BACKLOG_RELATIONS) + ".")
            if kind not in BACKLOG_RELATIONS.get(relation, ()):
                raise ToolError(backlog_link_kinds(k, relation, kind))
            label = str(link.get("label") or "")
            if label and k == "add_links":                      # stored: cleaned, no count line, limit on the result
                label = hidden_gone(label, agent, "backlog label", told=False)
            label = " ".join(label.split())
            if len(label) > BACKLOG_TEXT_MAX["label"]:
                raise ToolError("A link's label is at most 160 characters.")
            f[k].append({"relation": relation, "kind": kind, "ref": str(link.get("ref") or "").strip(),
                         **({"label": label} if label and k == "add_links" else {})})
    if a.get("base_revision") is not None:
        rev = a["base_revision"]         # a whole number as such: never int(1.9) == 1, never True
        if isinstance(rev, float) and rev.is_integer():
            rev = int(rev)
        elif isinstance(rev, str) and re.fullmatch(r"[0-9]{1,19}", rev.strip()):
            rev = int(rev.strip())
        if isinstance(rev, bool) or not isinstance(rev, int) or not 0 <= rev < 2 ** 63:
            raise ToolError("base_revision is a whole number: the revision that backlog_get shows.")
        f["base_revision"] = rev
    if a.get("ack_notices"):
        f["ack_notices"] = True
    if a.get("id") not in (None, ""):
        f["id"] = str(a["id"]).strip()
    guard(agent, *[v for v in f.values() if isinstance(v, str)],
          *[link.get("label", "") + " " + link["ref"] for k in ("add_links", "remove_links") for link in f.get(k, ())])
    return f


def backlog_link_target(reader, item, relation, kind, ref):
    """(canonical ref) of a link that the caller adds or removes, or ToolError "No such <kind> <ref>" when it may not
    see the target (no oracle). item: the row as it will be (its id None on a create)."""
    if kind == "goal" and not reader.manager:
        raise ToolError("Only the manager links an item to a goal.")
    if kind == "item":
        try:
            target = backlog_item_ref(reader.agent, ref)
        except ToolError:
            raise ToolError(f"No such item {clip(ref, 40)}.")
        if not board_readable(reader.agent, target):
            raise ToolError(f"No such item {clip(ref, 40)}.")
        if target["id"] == item["id"]:
            raise ToolError("An item does not link to itself.")
        return bref(target["id"]), target["id"]
    try:
        canon, ref_id = backlog_ref(kind, ref)
    except BacklogFault:
        raise ToolError(f"No such {kind} {clip(ref, 40)}.")
    ok, _row, gone = reader.target(kind, canon, ref_id)
    if ok is None:
        raise ToolError("Knowledge index temporarily unreadable; retry.")
    if not ok or gone:
        raise ToolError(f"No such {kind} {canon}.")
    return canon, ref_id


def backlog_cycle(item_id, target_id):
    """True when item `item_id` blocked_by item `target_id` closes a loop: `target_id` already waits on `item_id`."""
    todo, seen = [target_id], set()
    while todo:
        at = todo.pop()
        if at == item_id:
            return True
        if at in seen:
            continue
        seen.add(at)
        for r in DB.execute("SELECT target_ref FROM backlog_links WHERE item_id=? AND relation='blocked_by' AND "
                            "target_kind='item'", (at,)).fetchall():
            m = re.fullmatch(r"B-([0-9]+)", r["target_ref"])
            if m:
                todo.append(int(m.group(1)))
    return False


def backlog_similar(agent, title, slug, but):
    """Advisory, at a create: open or do_not_build items that the caller reads with the same title or slug, and fleet
    vetoes whose title or reason holds the title (never their other fields)."""
    key = " ".join(re.findall(r"[a-z0-9]+", title.lower()))
    found = []
    for r in read_rows("SELECT * FROM backlog_items WHERE state IN ('queued','active','parked','do_not_build') AND "
                       "id!=? ORDER BY id", (but,)):
        mine = board_readable(agent, r)
        same = " ".join(re.findall(r"[a-z0-9]+", r["title"].lower())) == key
        if mine and ((key and same) or (slug and r["slug"] == slug)):     # a title of no a-z0-9 matches nothing
            found.append(bref(r["id"]) + (" (do_not_build)" if r["state"] == "do_not_build" else ""))
        elif not mine and backlog_veto(r) and key and (same or key in " ".join(
                re.findall(r"[a-z0-9]+", r["decision_reason"].lower()))):
            found.append(bref(r["id"]) + " (do_not_build fleet)")
    return found


def backlog_unblocked(agent, item_id, t0):
    """Advisory, after an item is done: the queued items of the caller's boards that waited on it and are ready now."""
    out = []
    for d in read_rows("SELECT DISTINCT b.* FROM backlog_links l JOIN backlog_items b ON b.id=l.item_id WHERE "
                       "l.relation='blocked_by' AND l.target_kind='item' AND l.target_ref=? AND b.state='queued' "
                       "ORDER BY b.id", (bref(item_id),)):
        if board_readable(agent, d):
            try:
                if not backlog_blocked(d, backlog_eval(d, t0)):
                    out.append(bref(d["id"]))
            except Exception:
                print_fault()
    return out


def backlog_link_kinds(field, relation, kind):
    """backlog_save's refusal of a link in `field` (add_links or remove_links) whose kind its relation does not take,
    or whose relation is none of BACKLOG_RELATIONS: what it takes, and the link that it takes, written out."""
    if relation in BACKLOG_RELATIONS:
        kinds = BACKLOG_RELATIONS[relation]
        return (f"A {relation} link takes {', '.join(kinds)}, and this one has kind {json.dumps(kind[:40])}, so "
                f"nothing was saved: call backlog_save again with {field} "
                f"[{{\"relation\": \"{relation}\", \"kind\": \"{kinds[0]}\", "
                f"\"ref\": \"{BACKLOG_PREFIX.get(kinds[0], 'T')}-7\"}}], with your own id.")
    return (f"A link's relation is one of {', '.join(BACKLOG_RELATIONS)}, and this one has {json.dumps(relation[:40])}, "
            f"so nothing was saved: call backlog_save again with {field} "
            f"[{{\"relation\": \"blocked_by\", \"kind\": \"task\", \"ref\": \"T-7\"}}], with your own id.")


def t_backlog_save(agent, a):
    """backlog_save: create an item, or change one, with its links, in one transaction; idempotent by request_id."""
    context = getattr(CALL, "context", None)
    backlog_utf8(a, [k for k in BACKLOG_TEXT_MAX if k != "label"])      # the text fields are cleaned
    f = backlog_fields(agent, a)
    command, stored = agent_write(agent, "backlog_save", a, f)
    if stored:
        return stored["text"]
    t0, mgr = now(), manager_name()
    is_mgr = agent == mgr
    reader = BacklogReader(agent, context)
    with transaction():
        if "id" in f:
            row = backlog_item_ref(agent, f["id"])
            row = DB.execute("SELECT * FROM backlog_items WHERE id=?", (row["id"],)).fetchone()
            if not board_writable(agent, row):
                if backlog_veto(row) or board_readable(agent, row):     # no keeper's name: a reader of four
                    raise ToolError(f"Refused: {bref(row['id'])} is on a board that you do not change.")   # fields
                raise ToolError(f"No such item {clip(f['id'], 40)}.")
            if "base_revision" in f and f["base_revision"] != row["revision"]:
                raise ToolError(f"{bref(row['id'])} is at revision {row['revision']}, not {f['base_revision']}. Read "
                                f"it again with backlog_get.")
            new = {k: row[k] for k in row.keys()}
        else:
            if "title" not in f:
                raise ToolError("A new item needs a title.")
            row = None
            new = {"id": None, "slug": None, "title": "", "summary": "", "done_when": "", "state": "queued",
                   "scope": "board", "priority": "p2", "keeper": agent, "assignee": None, "lane": "", "wave": "",
                   "wip_group": "", "due_at": None, "recheck_at": None, "decision_reason": "", "had_blocker": 0,
                   "revision": 0}
        only_ack = row is not None and set(f) - {"id", "base_revision"} == {"ack_notices"}
        if row is not None and row["state"] == "do_not_build" and not is_mgr and not only_ack:
            raise ToolError("Only the manager changes a do_not_build item, or reopens it.")
        for k in ("title", "summary", "done_when", "decision_reason", "lane", "wave", "wip_group", "slug", "state",
                  "priority", "scope", "assignee", "due_at", "recheck_at"):
            if k in f:
                new[k] = f[k]
        if "worked_by" in f and "state" not in f and new["state"] in ("queued", "parked"):
            new["state"] = "active"
        if new["scope"] != (row["scope"] if row is not None else "board") and not is_mgr:
            raise ToolError("Only the manager sets an item's scope.")
        if new["scope"] == "fleet" and new["state"] != "do_not_build":
            raise ToolError("scope fleet is for a do_not_build item only: set scope board with that state.")
        if new["state"] in ("do_not_build", "dropped") and not new["decision_reason"]:
            raise ToolError(f"state {new['state']} needs decision_reason: why, in one line.")
        old_keeper = new["keeper"]
        target = f.get("keeper") or old_keeper
        upward = False
        if target != old_keeper or (row is None and "keeper" in f):
            if not backlog_keeper_ok(target) or not (
                    is_mgr or target == agent or agent in line_above(target) or target in line_above(agent)):
                raise ToolError(f"Refused: {clip(target, 40)} cannot keep an item of yours: name an agent of your "
                                f"reporting line whose Shell box is on.")
            upward = not manages_or_self(agent, target)
        # the assignee: in the team, and someone that the keeper may give work to
        if "assignee" in f and new["assignee"] is not None:
            who = new["assignee"]
            if who not in agents() or not (who == target or target == mgr or may_give(target, who) or
                                           target in line_above(who) or manages_or_self(agent, who)):
                raise ToolError(f"Refused: {clip(who, 40)} is not an agent that {target} gives work to.")
        # links, checked as the caller sees their targets
        item_id = row["id"] if row is not None else None
        have = {(r["relation"], r["target_kind"], r["target_ref"]): r for r in
                DB.execute("SELECT * FROM backlog_links WHERE item_id=?", (item_id,)).fetchall()} if row else {}
        adds, removes = [], []
        for link in f.get("remove_links", ()):
            # by its ref as the item shows it, so a target that went, or that the caller no longer reads, and a
            # stored ref of no form (a faulted item, A-205 note 2) can still be unlinked; a goal's is the manager's
            if link["kind"] == "goal" and not is_mgr:
                raise ToolError("Only the manager links an item to a goal.")
            try:
                canon = backlog_ref(link["kind"], link["ref"])[0]
            except BacklogFault:
                canon = link["ref"]
            if link["kind"] == "item" and not re.fullmatch(r"(?:B-)?[0-9]+", link["ref"], re.I):
                try:
                    canon = bref(backlog_item_ref(agent, link["ref"])["id"])
                except ToolError:
                    pass
            key = (link["relation"], link["kind"], canon)
            if key not in have:
                raise ToolError(f"{bref(item_id) if item_id else 'The item'} has no link {link['relation']} {canon}.")
            removes.append(key)
        worked = [{"relation": "worked_by", "kind": "task", "ref": f["worked_by"]}] if "worked_by" in f else []
        for link in f.get("add_links", []) + worked:
            canon, ref_id = backlog_link_target(reader, new, link["relation"], link["kind"], link["ref"])
            key = (link["relation"], link["kind"], canon)
            if key in have and key not in removes or key in {(x[0], x[1], x[2]) for x in adds}:
                continue
            if key[:2] == ("blocked_by", "item") and item_id is not None and backlog_cycle(item_id, ref_id):
                raise ToolError(f"Refused: adding blocked_by {canon} creates a dependency cycle.")
            adds.append((*key, link.get("label", "")))
        if len(have) - len(removes) + len(adds) > BACKLOG_LINKS_MAX:
            raise ToolError(f"An item has at most {BACKLOG_LINKS_MAX} links.")
        # active: an open worked_by task, and no other active item of the keeper's wip group
        if new["state"] == "active" and (row is None or row["state"] != "active" or "wip_group" in f or upward or
                                         target != old_keeper):
            tasks = [k[2] for k in have if k[0] == "worked_by" and k not in removes] + \
                [x[2] for x in adds if x[0] == "worked_by"]
            open_ids = [int(r[2:]) for r in tasks if r.startswith("T-")]
            live = DB.execute(f"SELECT 1 FROM tasks WHERE id IN ({','.join('?' * len(open_ids)) or 'NULL'}) AND state "
                              f"NOT IN ({','.join('?' * len(TERMINAL))}) LIMIT 1", (*open_ids, *TERMINAL)).fetchone()
            if live is None:
                raise ToolError("state active needs an open task that works on it: give worked_by=\"T-<id>\"." +
                                (" To hand over an item whose task has ended, give state=\"queued\" in the same call."
                                 if row is not None and target != old_keeper and "state" not in f else ""))
        taken_slugs, taken_wip = backlog_taken(target, item_id)
        if not upward:
            if new["slug"] is not None and new["state"] not in ("done", "dropped") and new["slug"] in taken_slugs:
                raise ToolError(f"Refused: {target}'s board has an item with slug {new['slug']} already.")
            if new["state"] == "active" and new["wip_group"] and new["wip_group"] in taken_wip:
                raise ToolError(f"Refused: {target}'s board has an active item in wip_group {new['wip_group']} "
                                f"already: one at a time.")
        # the write
        changed = [k for k in ("title", "summary", "done_when", "decision_reason", "lane", "wave", "wip_group",
                               "slug", "priority", "scope", "assignee", "due_at", "recheck_at")
                   if row is None or new[k] != row[k]]
        old_state = row["state"] if row is not None else None
        closed_at = (row["closed_at"] if row is not None and old_state in BACKLOG_CLOSED else t0) \
            if new["state"] in BACKLOG_CLOSED else None
        # an item that changes keeper is written on the old board with no slug and never active, and takes its slug
        # and its state on the new board only (backlog_land): the old board's slugs and wip groups never meet it there
        moving = target != old_keeper
        slug_here = None if moving else new["slug"]
        state_here = "queued" if moving and new["state"] == "active" else new["state"]
        if row is None:
            item_id = DB.execute(
                "INSERT INTO backlog_items(slug,title,summary,done_when,state,scope,priority,keeper,assignee,lane,"
                "wave,wip_group,due_at,recheck_at,decision_reason,had_blocker,revision,created,updated,created_by,"
                "updated_by,closed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,1,?,?,?,?,?)",
                (slug_here, new["title"], new["summary"], new["done_when"], state_here,
                 new["scope"], new["priority"], old_keeper, new["assignee"], new["lane"], new["wave"],
                 new["wip_group"], new["due_at"], new["recheck_at"], new["decision_reason"], t0, t0, agent, agent,
                 closed_at)).lastrowid
            backlog_event(item_id, agent, "created", f"{new['state']} on {old_keeper}'s board", t0)
        elif changed or old_state != new["state"] or adds or removes or f.get("ack_notices") or moving:
            DB.execute("UPDATE backlog_items SET slug=?, title=?, summary=?, done_when=?, state=?, scope=?, priority=?, "
                       "assignee=?, lane=?, wave=?, wip_group=?, due_at=?, recheck_at=?, decision_reason=?, "
                       "had_blocker=CASE WHEN ?='queued' THEN had_blocker ELSE 0 END, "
                       "revision=revision+1, updated=?, updated_by=?, closed_at=? WHERE id=?",
                       (slug_here, new["title"], new["summary"], new["done_when"], state_here, new["scope"],
                        new["priority"], new["assignee"], new["lane"], new["wave"], new["wip_group"], new["due_at"],
                        new["recheck_at"], new["decision_reason"], new["state"], t0, agent, closed_at, item_id))
            if changed:
                backlog_event(item_id, agent, "updated", ", ".join(changed), t0)
            if old_state != new["state"]:
                backlog_event(item_id, agent, "state", f"{old_state} -> {new['state']}", t0)
        for key in removes:
            DB.execute("DELETE FROM backlog_links WHERE item_id=? AND relation=? AND target_kind=? AND target_ref=?",
                       (item_id, *key))
            backlog_event(item_id, agent, "unlinked", f"{key[0]} {key[2]}", t0)
        for relation, kind, canon, label in adds:
            DB.execute("INSERT INTO backlog_links(item_id,relation,target_kind,target_ref,label,created,created_by) "
                       "VALUES(?,?,?,?,?,?,?)", (item_id, relation, kind, canon, label, t0, agent))
            backlog_event(item_id, agent, "linked", f"{relation} {canon}", t0)
        # sticky notices that this write clears
        if f.get("ack_notices") or new["state"] in BACKLOG_CLOSED:
            DB.execute("DELETE FROM backlog_notices WHERE item_id=?", (item_id,))
        else:
            if new["state"] != "queued" or any(x[0] == "blocked_by" for x in adds):
                DB.execute("DELETE FROM backlog_notices WHERE item_id=? AND kind='now_ready'", (item_id,))
            if "assignee" in f and new["assignee"] is not None:
                DB.execute("DELETE FROM backlog_notices WHERE item_id=? AND kind='assignee_gone'", (item_id,))
        # the keeper's change, last: up the line it is never refused (backlog_land) and its answer is one sentence
        if moving:
            current = DB.execute("SELECT * FROM backlog_items WHERE id=?", (item_id,)).fetchone()
            if upward and current["assignee"] == agent:
                DB.execute("UPDATE backlog_items SET assignee=NULL WHERE id=?", (item_id,))
            backlog_land(current, target, new["slug"], new["state"], taken_slugs, taken_wip, old_keeper, agent, t0,
                         f"Transferred from {old_keeper} by {agent}")
        # the save that closes the last open item: the sweep stops with it, so the seed and the seen keys go now, as
        # in backlog_restored (only a save closes an item; the keeper's move parks)
        if old_state in BACKLOG_LIVE and new["state"] in BACKLOG_CLOSED and \
                DB.execute(BACKLOG_OPEN_SQL + " LIMIT 1").fetchone() is None:
            kv_set_rows("backlog_sweep_seen", None)
            kv_set_rows("backlog_sweep_seed", None)
        if upward:
            answer = f"Transferred {bref(item_id)} to {target}."
        else:
            final = DB.execute("SELECT revision, state FROM backlog_items WHERE id=?", (item_id,)).fetchone()
            answer = (f"{'Created' if row is None else 'Saved'} {bref(item_id)} ({final['state']}, revision "
                      f"{final['revision']}).")
            try:
                if row is None:
                    similar = backlog_similar(agent, new["title"], new["slug"], item_id)
                    if similar:
                        answer += " Similar: " + ", ".join(similar[:5]) + "."
                if new["state"] == "done" and old_state != "done":
                    ready = backlog_unblocked(agent, item_id, t0)
                    if ready:
                        answer += " Unblocked (now ready): " + ", ".join(ready[:10]) + "."
            except Exception:
                print_fault()
        keep_command(command, {"text": answer}, t0)
    return answer


# ---------------------------------------------------------------- the owner's read (GET /ui/backlog)

BACKLOG_UI_PAGE = 100       # items of one GET /ui/backlog at most
BACKLOG_UI_STATES = ("open",) + BACKLOG_STATES      # open: queued, active and parked together


def backlog_ui_item(item, t0):
    """One item for the owner's read: its columns, its links as refs (never a target's title or answer), its notices,
    its live conditions and whether it is blocked or ready. A fault stays with the item (spec 4.2): the item comes
    with its columns and links, `fault` names the exception, and its conditions are empty. read_row only."""
    links = backlog_links_of(item["id"])
    view = {"id": bref(item["id"]), **{k: item[k] for k in (
        "slug", "title", "summary", "done_when", "state", "scope", "priority", "keeper", "assignee", "lane", "wave",
        "wip_group", "due_at", "recheck_at", "decision_reason", "revision", "created", "updated", "closed_at")},
        "links": [{"relation": x["relation"], "kind": x["target_kind"], "ref": x["target_ref"], "label": x["label"]}
                  for x in links],
        "notices": [], "conditions": [], "blocked": False, "ready": False, "fault": None}
    try:
        ev = backlog_eval(item, t0, links)
        view["notices"] = [{"kind": n["kind"], "detail": n["detail"], "at": n["at"]} for n in ev["notices"]]
        view["conditions"] = sorted({tag for _key, tag in ev["conds"]})
        view["blocked"] = backlog_blocked(item, ev)
        view["ready"] = item["state"] == "queued" and not view["blocked"]
    except Exception as e:
        print_fault()
        view["fault"] = type(e).__name__
    return view


def ui_backlog(handler, query):
    """GET /ui/backlog?db=<generation>[&agent=<keeper>][&state=<open|state>][&before=<id>][&limit=<1-100>]: the
    backlog items of the fleet, newest first, for the owner, who reads every board. A read with no write and no
    model: each item comes with its live conditions, as backlog_list evaluates them. state open (the default) gives
    queued, active and parked items; counts gives the items of each state, of the agent's board when agent is given."""
    if not handler.ui_allowed():
        return
    generation = kv_get("db_id")
    if query.get("db") != generation:
        return handler.json(409, refusal_words.answer("hub_changed"))
    agent = query.get("agent") or None
    state = query.get("state") or "open"
    if state not in BACKLOG_UI_STATES:
        return handler.json(400, {"error": "state must be one of " + ", ".join(BACKLOG_UI_STATES)})
    try:
        before, limit = int(query.get("before") or 0), int(query.get("limit") or BACKLOG_UI_PAGE)
        if not 0 <= before < 2 ** 53 or not 1 <= limit <= BACKLOG_UI_PAGE:
            raise ValueError()
    except ValueError:
        return handler.json(400, {"error": f"before must be an item id and limit 1 to {BACKLOG_UI_PAGE}"})
    states = BACKLOG_LIVE if state == "open" else (state,)
    with LOCK:
        if agent and agent not in agents() and not read_row("SELECT 1 FROM backlog_items WHERE keeper=? LIMIT 1",
                                                            (agent,)):
            return handler.json(404, refusal_words.answer("no_such_agent"))
        t0 = now()
        rows = read_rows("SELECT * FROM backlog_items WHERE (?=0 OR id<?) AND (? IS NULL OR keeper=?) AND state IN "
                         f"({','.join('?' * len(states))}) ORDER BY id DESC LIMIT ?",
                         (before, before, agent, agent, *states, limit + 1))
        counts = {s: 0 for s in BACKLOG_STATES}
        for r in read_rows("SELECT state, COUNT(*) AS n FROM backlog_items WHERE (? IS NULL OR keeper=?) "
                           "GROUP BY state", (agent, agent)):
            counts[r["state"]] = r["n"]
        result = {"db": generation, "agent": agent, "state": state, "counts": counts,
                  "items": [backlog_ui_item(r, t0) for r in rows[:limit]],
                  "next": rows[limit]["id"] + 1 if len(rows) > limit else None}
    return handler.json(200, scrub(result), {"Cache-Control": "no-store"})
