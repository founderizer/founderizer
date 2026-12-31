# hub/page_controls.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the controls that
# Founderizer draws beside an artifact, what a person's press in one of them proves, and what it does: it writes one row
# (page_press_row), or it puts the version that waits in place (page_version_yes).

import collections, hashlib, json, re, secrets


# The proof that a person pressed in a control of Founderizer's own: with which hand, in which app and on which device,
# the id of the control, and the hash of exactly what the screen showed. Only page_proof makes one, from the facts of a
# request itself, and only page_control_press takes one. So what a press does is out of the reach of an agent's tool, of
# page code, of a person's AI program and of the owner's AI tools (owner_tool).
PageProof = collections.namedtuple("PageProof", "hand app device control shown")
PAGE_PROOF_WORDS = ("Only a press in Founderizer, on the owner’s computer or a registered device, decides this. AI "
                    "agents and other programs can’t.")

# A control that Founderizer draws, and not the page. The owner's app asks the hub for one and says the one thing that a
# press would do, shows that whole in its own frame, and sends the press with the control's id and the hash of what it
# showed. So the page chooses at most what the app asks for, before the person sees it: nothing that it does later
# changes the place, the target or the words of the press. The controls are in memory alone, so no record, no receipt,
# no log and no copy of the fleet holds the id of one, and after a start of the hub the app asks again.
PAGE_CONTROLS = {}              # id -> what page_control_open keeps of it, the oldest first; under LOCK
PAGE_CONTROLS_MOST = 512
PAGE_CONTROLS_EACH = 8          # of one artifact in one app: the code of a page ends no control of another artifact
PAGE_CONTROL_PLACE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
PAGE_TOOL_HELD = "AI tools open no artifact. Open it in Founderizer."       # S25: a read by the owner's AI tools
PAGE_CONTROL_GONE = "This button is no longer valid. Look at it again."


def page_proof(handler, control, shown):
    """The PageProof of the owner's request `handler`, or a Refusal: the press in the control with the id `control`.
    `shown` is the hash of what the screen showed (page_proof_sha), as the app sends it with the press. The hand comes
    from the request (request_hand): an AI session, a program with an owner's key, a connected app and a chat app are no
    press."""
    session = (handler.headers.get("X-Fleet-Session") or "").strip() or None
    hand = request_hand(handler.headers.get("X-Fleet-Client", "").strip(), handler.ui_device, None, None, session)
    if hand not in ("app", "device"):
        raise Refusal(403, PAGE_PROOF_WORDS)
    if not page_sha(shown) or not isinstance(control, str):
        raise Refusal(400, "The press doesn’t say what it is for. Update Founderizer and try again.")
    return PageProof(hand, DRAWS_COMPUTER if handler.ui_device is None else device_app(handler.ui_device),
                     handler.ui_device, control, shown)


def page_proof_sha(kind, app, device, body):
    """The hash of one decision as a screen of `app` on `device` shows it to the owner, of its `kind` and its `body`,
    with all that the yes is about."""
    return hashlib.sha256(blueprint_json({"person": "owner", "app": app, "device": device, "kind": kind,
                                          "body": body})).hexdigest()


def page_proof_holds(proof, kind, body):
    """Refuse unless `proof` is a person's press for exactly this decision."""
    if not isinstance(proof, PageProof):
        raise Refusal(403, PAGE_PROOF_WORDS)
    if proof.shown != page_proof_sha(kind, proof.app, proof.device, body):
        raise Refusal(409, "This changed after it was shown. Look at it again.")


def page_control_end(pid, app, place):
    """Under LOCK: the control in `place` of artifact `pid` in `app` ends. The app asks for another one there, so the
    screen shows the old one no more, also when the hub gives none."""
    for cid in [cid for cid, c in PAGE_CONTROLS.items() if (c["page"], c["app"], c["place"]) == (pid, app, place)]:
        del PAGE_CONTROLS[cid]


def page_control_open(page_row, app, device, place, kind, body, ask=None):
    """Under LOCK: a new control in `place` of artifact `page_row` in `app` on `device`, for the decision of this `kind`
    with this `body`, whole as the screen shows it. `ask`: what the press needs beside it. The control of before in that
    place ends, and so does the oldest one past a limit: its press is refused then, and never does what another one's
    would. (its id, the hash that the press sends)."""
    try:
        shown = page_proof_sha(kind, app, device, body)
    except ValueError:              # a number that no JSON holds, or a text that is none
        raise Refusal(400, "Enter a value that this list can keep.") from None
    page_control_end(page_row["id"], app, place)
    mine = [cid for cid, c in PAGE_CONTROLS.items() if (c["page"], c["app"]) == (page_row["id"], app)]
    for cid in mine[:max(0, len(mine) + 1 - PAGE_CONTROLS_EACH)]:
        del PAGE_CONTROLS[cid]
    while len(PAGE_CONTROLS) >= PAGE_CONTROLS_MOST:
        del PAGE_CONTROLS[next(iter(PAGE_CONTROLS))]
    control = secrets.token_urlsafe(24)
    PAGE_CONTROLS[control] = {"page": page_row["id"], "app": app, "device": device, "place": place, "ask": ask,
                              "shown": shown, "done": None}
    return control, shown


def page_control_press(pid, proof, act, ahead=lambda: None):
    """The press `proof` in its control of artifact `pid` does `act(control)`, once: act asks page_proof_holds with what
    stands now, does the one thing and gives its answer. The same press again, from an app that lost the answer, gets
    that one. Anything that is no PageProof, an id that ended, and one of another artifact, app, device or hash are
    refused. So is a press after what the screen showed has changed, and one that act refuses: that control ends then,
    and the app asks for a new one. (the answer, whether it is the first one's again).

    act runs under LOCK, with the control looked at right before it and its answer kept right after it, so of two
    presses at once one does it and the other gets its answer, and a control that ended meanwhile does nothing.
    `ahead()`: the long part of the check, with no LOCK held; it refuses as act does, and it changes nothing."""
    if not isinstance(proof, PageProof):
        raise Refusal(403, PAGE_PROOF_WORDS)

    def mine():
        held = PAGE_CONTROLS.get(proof.control)
        if held is None or (held["page"], held["app"], held["device"], held["shown"]) != \
                (pid, proof.app, proof.device, proof.shown):
            raise Refusal(409, PAGE_CONTROL_GONE)
        return held
    refused = None
    with LOCK:
        done = mine()["done"]
    if done is None:
        try:
            ahead()
        except (Refusal, ToolError) as e:
            refused = e
    with LOCK:
        held = mine()
        if held["done"] is not None:
            return held["done"], True
        try:
            if refused is not None:
                raise refused
            held["done"] = act(held)
        except (Refusal, ToolError):
            del PAGE_CONTROLS[proof.control]
            raise
        return held["done"], False


def page_press_body(page_row, ask):
    """What a press that writes one row of artifact `page_row` does, whole, as the screen shows it: the fleet's records,
    the artifact with its title and its live version, and the one write `ask` ({list, op, key, value}) with the revision
    of the row that it meets (0: none). No agent's name: a new one changes nothing. A text with a registered login is
    masked here, before the hash: so the hash is of what the app gets, and one that is registered between the look and
    the press asks for another look."""
    there = read_row("SELECT revision FROM page_rows WHERE page=? AND list=? AND key=?",
                     (page_row["id"], ask["list"], ask["key"]))
    return scrub(dict(ask, db=kv_get("db_id"), page=f"PG-{page_row['id']}", title=page_row["title"],
                      version=page_row["current_version"], row_revision=there["revision"] if there else 0))


def page_press_row(page_row, proof):
    """Under LOCK: the press `proof` writes the one row of artifact `page_row` that its control was opened for, as that
    person's own hand. (its answer, whether it is the first one's again)."""
    def write(control):
        ask = control["ask"]
        page_proof_holds(proof, "row", page_press_body(page_row, ask) if ask else None)
        list_row = read_row("SELECT * FROM page_lists WHERE page=? AND name=?", (page_row["id"], ask["list"]))
        if list_row is None:
            raise Refusal(409, PAGE_CONTROL_GONE)
        key, revision, token = page_write_row(page_row, list_row, ask["op"], ask["key"], ask["value"], "owner",
                                              proof.hand, None, channel=PAGE_NATIVE)
        return {"list": ask["list"], "key": key, "op": ask["op"], "list_revision": revision, "token": token}
    return page_control_press(page_row["id"], proof, write)


def page_waiting_change(row):
    """What the version of artifact `row` that waits would change, whole, as a screen shows it to the person who decides
    (page_version_yes), or None when none waits: the fleet's records (a restore gives them another id), how often the
    artifact went to another keeper since (`moved`; no agent's name, because a new name is no other keeper), the live
    version, the new title, the new lists, all that they take from those of now (`gone`, page_lists_gone: each list
    that goes, an empty one too, each choice, and how many rows of whom go or are not shown any more), and each file by
    its SHA-256. `revisions`: that of each list in `gone`, which each write of a row raises. So the yes holds for
    exactly the rows that the screen showed: a new row, a changed one, and one in the place of another ask for another
    look, and a write to a list that the version leaves alone does not."""
    waits = read_row(f"SELECT w.*, v.id AS version_id, {page_kit_sha_sql('v.kit_sha256')} AS kit_sha256, "
                     f"{PAGE_COUNT_SQL} AS own_files, v.kit_major FROM page_waits w JOIN page_versions v ON "
                     "v.page=w.page AND v.version=w.version WHERE w.page=?", (row["id"],))
    if waits is None:
        return None
    lists = None if waits["lists"] is None else json.loads(waits["lists"])
    gone = page_lists_gone(row, lists)
    touched = {name for what in gone.values() for name in what}
    now_there = read_rows("SELECT name, revision FROM page_lists WHERE page=? ORDER BY name", (row["id"],))
    # None for one that is not whole; its bytes in the store are read later (page_version_yes)
    own = page_own_files(read_rows(PAGE_FILES_SQL, (waits["version_id"],)), waits["own_files"], lambda *_one: True)
    return {"db": kv_get("db_id"), "page": row["id"], "moved": waits["moved"], "name": row["name"],
            "live": row["current_version"], "version": waits["version"], "title": waits["title"], "lists": lists,
            "gone": {**gone, "lists": {name: one["rows"] for name, one in gone["lists"].items()}} if gone else {},
            "revisions": {r["name"]: r["revision"] for r in now_there if r["name"] in touched},
            "kit": waits["kit_sha256"], "kit_major": waits["kit_major"],
            "own_files": waits["own_files"], "files": own and [[path, *one] for path, one in sorted(own.items())]}


def page_waiting_asked(pid, proof):
    """(the row of artifact `pid`, page_waiting_change) of the version that waits, once `proof` is a person's press for
    exactly this change; else a Refusal. It refuses also what no yes puts right: a version of a layout that is locked
    now, and one that brings back a list that the artifact dropped for good. One with a kit of a newer release closes
    the whole artifact (pages_unknown), so nothing of it waits here."""
    row = read_row("SELECT * FROM pages WHERE id=?", (pid,))
    change = page_waiting_change(row) if row and row["ended"] is None and row["removed"] is None and \
        page_shown(row) else None
    if change is None:
        raise Refusal(404, "No new version of this artifact waits for a decision.")
    page_proof_holds(proof, "version", change)
    if row["layout_locked"] != 0 or page_lists_spent(row, change["lists"]):
        raise Refusal(409, page_waiting_broken(row))
    return row, change


def page_waiting_broken(row):
    """The words of a yes that does nothing, because the version of artifact `row` that waits would not open."""
    return (f"The new version of {page_called(row)} can’t open, so nothing changed: the version of now stays, with its "
            f"entries. Ask {shown_role(row['keeper'])} to write it again.")


def page_version_yes(pid, proof, t0):
    """A person's yes to the version of artifact `pid` that waits: it is the live one, with its title and its lists, and
    the rows of the lists that it drops go, all in one transaction. `proof`: the person's press in a control that was
    opened for exactly this change (page_control_open with the kind "version" and page_waiting_change), and in nothing
    else. So a version that took the place of the one on the screen, another keeper, a restore, or another row than
    those that the screen showed needs another look.

    The rows go for good, so all that its opening needs is there first, by the look that opens the artifact
    (page_closed) and that a copy of the fleet takes (page_own_files): its own files with none under kit/, each by its
    bytes, as many as it was written with and the index.html among them, and its kit, read before LOCK. Under LOCK the
    change is the same one again, so its files are too. A version that is not whole changes nothing. No route calls it
    yet. The number of the version."""
    def whole():
        row, change = page_waiting_asked(pid, proof)
        if change["files"] is None or page_version_kit(change["kit"]) is None or \
                any(page_bytes(*one) is None for _path, *one in change["files"]):
            raise Refusal(409, page_waiting_broken(row))

    def put(_control):
        with transaction():
            change = page_waiting_asked(pid, proof)[1]
            DB.execute("DELETE FROM page_waits WHERE page=?", (pid,))
            page_wait_part(pid, False)
            page_version_put(pid, change["version"], change["title"], change["lists"], t0)
            log("hub", f"PG-{pid}: version {change['version']} is live, by a person's yes")
        page_notify(pid)
        return change["version"]
    return page_control_press(pid, proof, put, whole)[0]
