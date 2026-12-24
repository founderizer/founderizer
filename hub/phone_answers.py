# hub/phone_answers.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the checks of a
# phone's press of a Needs-you card against what the phone was shown, and its one receipt (owner feature
# phone_answer_receipts, api/changes/phone_answer_receipts.md; plan A-604, section 3, steps 2 and 3).
#
# The ping's sealed part (ping_payload) and the phone's read (mobile_state) give each card's decision version; the ping
# also gives its own id (`ping`), a random word of that ping alone (`ping_token`) and the end of its window
# (`expires`). A press that names any of them in its body (`fleet`, `version`, `ping`, `ping_token`, `action`) is
# checked at the hub, under LOCK, before anything of it is applied: phone_decision_refusal. Each refusal is a 409 with
# its own `code` and `open_current: true`, which the phone answers by opening the card as it is now. A press with none
# of them is answered as before. One request_id is one receipt: the row keeps what was pressed and where
# (ui_requests.pressed, .device), and an exact retry gets the first answer again (phone_replay) without the card's
# options of today; GET /ui/mobile/requests/<request_id> reads whether it arrived (phone_receipt_read).

import hashlib, hmac, json, re, refusal_words, secrets, threading, uuid


PHONE_PRESS_WINDOW = 86400     # seconds after its ping is made that a press from it counts: Apple's PUSH_KEEP
PHONE_DECISION_FIELDS = ("fleet", "version", "ping", "ping_token", "action")
PHONE_VERSION = re.compile(r"\A[0-9a-f]{16}\Z")
PHONE_PING_TOKEN = re.compile(r"\A[0-9a-f]{32}\Z")
# What a press is, beside its decision fields, for the comparison of a retry with the press that its request_id
# recorded (phone_pressed): the option or options, the words, the files and whether they were spoken. A signed
# statement is not kept (as before).
PHONE_PRESS_KEYS = PHONE_DECISION_FIELDS + ("choice", "choices", "steps", "answer", "attachments", "proposal_text",
                                            "spoken")
# The press that phone_submit applies now, in this thread: (request_id, a copy of its body), whose phone_pressed the
# write of its answer row keeps (phone_press_rows), in the same transaction, whichever path writes it (a Give, a
# draft's send)
PHONE_PRESS = threading.local()
SQLITE_INT_MAX = 2 ** 63 - 1     # the largest id that SQLite binds
# What a card asks and what each of its options does. A change of any of these is a new decision: a press of the old
# one is refused (need_changed). Its why, details and line of what to do are part of it, because their words can name
# the recipient, the cost, the deadline or the effect (the owner's steer of 21 December 2026): team_plan_move writes
# the plan and Details of an open team card in place. Its own recommendation (not a later step's, which its step_list
# holds), talk, later mark, waits, feature ask, the run state of its draft (proposal_exec) and the askers that it carries
# (question, questions, which question_needs_close rewrites in place) are not: they say whom the answer reaches, and a
# press stays.
DECISION_KEYS = ("title", "why", "details", "todo", "options", "multi", "kind", "door_call", "door_host", "door_auto",
                 "door_script", "github_app", "add_device", "give_agent", "give_level", "give_repos", "give_resource",
                 "run_command", "run_on", "proposal", "secret", "team_plan", "pictures", "card_files", "step_list",
                 "conversation")


def decision_version(need):
    """The card's decision version: 16 hex digits of what it asks and what its options do (DECISION_KEYS), which the
    phone gives back with a press and the hub compares for equality alone. A row or a dict. A card that holds nothing in
    `card_files` has the version that it had before that column was there (B-72), so a press of a card that was open
    when the hub took the column still counts."""
    keys = need.keys()
    said = {k: need[k] for k in DECISION_KEYS if k in keys and (k != "card_files" or need[k] is not None)}
    return hashlib.sha256(json.dumps(said, sort_keys=True, default=str).encode()).hexdigest()[:16]


def phone_ping_said(need, ping):
    """What a ping's sealed part says of the decision: its version, the ping's own id, its own random word and the
    end of its window. The word is what tells this hub's ping from the ping of a copy of its records (a restore, a
    twin with the same fleet id), whose rows count the same ids from the copy on."""
    return {"version": decision_version(need), "ping": ping["id"], "ping_token": ping["token"],
            "expires": ping["created"] + PHONE_PRESS_WINDOW}


def ping_token():
    """A new ping's own random word (pings.token): 32 hex digits."""
    return secrets.token_hex(16)


def ping_buttons(need, seal, reply, buttons):
    """The options that a ping of `need` carries as buttons, or None (ping_payload): only a sealed Needs-you ping, never
    a reply's, to a phone that gives back what it was shown (`buttons`), of a card that a ping may press
    (phone_buttons_ok), with 2 to NEED_OPTIONS_MAX options whose words fit a button."""
    if not seal or reply or not buttons:
        return None
    options = need_options(need)
    if 2 <= len(options) <= NEED_OPTIONS_MAX and all(len(o) <= PUSH_BUTTON for o in options) \
            and scrub(options) == options and phone_buttons_ok(need):
        return options
    return None


def phone_buttons_ok(need):
    """Whether a ping may carry the card's options as buttons, apart from the length of their words (ping_payload):
    not for a card that carries its grant, the door's card of a run, a card with pictures or files, a card whose first
    option starts on the Mac, a card with steps, a card of several choices, or a card with a draft email."""
    keys = need.keys()
    # the lane "Give on a card": no buttons for an item that carries its grant, whose Give the phone does not press;
    # the lane "Give on the iPhone" (owner API 1.247): none for the door's card of a run either, whose Run it once
    # signs a root script that a ping does not show (the owner's "Show the script" of 19 November 2026) and whose Full
    # access only the Mac signs: a tap opens the card, which shows the script. It replaces the `no_button` of 1.245.
    door_run = "door_host" in keys and need["door_host"]
    # owner API 1.285: and none for an item with pictures. A button on a notice shows words alone, and the owner must
    # not choose an ad that they did not see: a tap opens the card, which shows the pictures.
    pictured = "pictures" in keys and need["pictures"] or need_files_kept(need)      # and one with files (B-72)
    # and none for a GitHub App card or an Add device card, whose first option starts on the Mac (a GitHub page, the
    # Add device picture): a press of it on the lock screen closed the card and started nothing; nor for the card
    # "Set <server> back to Auto?", whose first option only the owner key on the Mac signs (a phone's press is a 409)
    on_mac = any(k in keys and need[k] for k in ("github_app", "add_device", "door_auto"))
    # owner API 1.404: and none for a card with steps, whose options are step 1's: a press of one that goes on would be
    # refused, and a tap opens the card at its first question
    stepped = "step_list" in keys and need["step_list"]
    # and none for a card of several choices (multi): a notice's press is one option, which the phone refuses for
    # such a card; a tap opens its list in the app (the owner's AI session, M-155787)
    several = "multi" in keys and need["multi"]
    # owner API 1.432: and none for a card with a draft email, whose "Send it" sends a text that a notice does not show
    # phone_answer_receipts: and none for a team card, which only a Mac or a PC approves (TEAM_PRESS_CLIENTS; a phone
    # declines it in the app): its approval from a notice was refused with TEAM_PRESS_WHERE, and the hub rewrites its
    # plan in place (team_plan_move)
    return need_give_view(need) is None and not door_run and not pictured and not on_mac and not stepped and \
        not several and \
        not need_proposal_draft(need) and team_card(need) is None


def phone_decided(data):
    """Whether a press names what the phone was shown (any of PHONE_DECISION_FIELDS)."""
    return isinstance(data, dict) and any(k in data for k in PHONE_DECISION_FIELDS)


def phone_decision_shape(data, need_id, choice):
    """The 400 words of a press whose decision fields have the wrong shape, or None."""
    if not phone_decided(data):
        return None
    if need_id is None:
        return "fleet, version, ping, ping_token and action answer a Needs-you item"
    fleet, version, ping, token, action = (data.get(k) for k in PHONE_DECISION_FIELDS)
    # null: the ping named no hub, because this hub has no fleet id yet (owner_ping_hub)
    if "fleet" in data and fleet is not None and not isinstance(fleet, str):
        return "fleet is the fleet id that the ping named, or null when it named none"
    if "version" in data and not (isinstance(version, str) and PHONE_VERSION.match(version)):
        return "version is the card's decision version, 16 hex digits"
    if "ping" in data and (isinstance(ping, bool) or not isinstance(ping, int)):
        return "ping is the id of the ping that the press came from"
    if ("ping" in data) != ("ping_token" in data) or \
            ("ping_token" in data and not (isinstance(token, str) and PHONE_PING_TOKEN.match(token))):
        return "ping_token is the ping's own ping_token, 32 hex digits, and comes with ping"
    if "action" in data and (not isinstance(action, str) or choice is None):
        return "action is the words of the option pressed, with its choice"
    # Run is the Mac's press of a command, whose exit status and output the replay of a request id does not compare:
    # it names no decision of the phone's (Hugo's point 3, T-13766)
    if data.get("ran") is not None:
        return "ran is the Mac's Run, which carries none of fleet, version, ping, ping_token and action"
    return None


def phone_pressed(data):
    """Under LOCK (its key's first use writes it): what a press that names its decision is, as ui_requests.pressed
    keeps it (canonical JSON), or None for a press that names none of PHONE_DECISION_FIELDS: its decision fields, its
    option or options, its words and its files. Its words are kept as a keyed fingerprint alone (phone_answer_print),
    never as text: a join item's answer is the code that the owner typed, which the join writes nowhere (Hugo's point
    1, T-13766). A draft's edited text is kept as its SHA-256 alone."""
    if not phone_decided(data):
        return None
    said = {k: data[k] for k in PHONE_PRESS_KEYS if k in data}
    if "answer" in said:
        said["answer"] = phone_answer_print(said["answer"])
    if isinstance(said.get("attachments"), list):
        said["attachments"] = sorted(said["attachments"], key=str)
    if isinstance(said.get("proposal_text"), str):
        said["proposal_text"] = hashlib.sha256(said["proposal_text"].encode()).hexdigest()
    return json.dumps(said, sort_keys=True, separators=(",", ":"), default=str)


def phone_answer_print(answer):
    """Under LOCK: the keyed fingerprint of a press's words, 64 hex digits: an HMAC under the hub's own key
    (fingerprint_salt), so that the same words give the same print after a restart. It keeps the words out of the
    record, and it is no more than that: the key is in the same database (kv fingerprint_key), so a reader of the
    whole database can test guesses, and a short code (a join code) falls to a search of its few symbols (Vera's N1,
    T-14000). A join code is used once, so its print names nothing that still opens. Anything that is not a string is
    kept as JSON gives it."""
    if not isinstance(answer, str):
        return answer
    return hmac.new(bytes.fromhex(fingerprint_salt("phone press answer")), answer.encode(), hashlib.sha256).hexdigest()


def phone_press_rows(request_id):
    """Inside the transaction that wrote the answer row of request_id (owner_message_rows, join_answer_rows), under
    LOCK: the press that phone_submit applies in this thread (PHONE_PRESS) goes into it, ui_requests.pressed, so that
    the press and its answer are one write, and an answer that fails keeps no press and no receipt."""
    in_transaction("phone_press_rows")
    now_pressed = getattr(PHONE_PRESS, "now", None)
    pressed = phone_pressed(now_pressed[1]) if now_pressed and now_pressed[0] == request_id else None
    if pressed is not None:
        DB.execute("UPDATE ui_requests SET pressed=? WHERE request_id=?", (pressed, request_id))


def phone_device_receipts(device, receipts):
    """The enrolled device's own record that its app gives back what it was shown (owner_devices.receipts), which
    each push registration says again (save_push_token). It stays when Apple ends the push token (send_ping deletes
    only owner_device_push), so a press of such an app is held to its fields with or without a token."""
    q("UPDATE owner_devices SET receipts=? WHERE device=?", (1 if receipts else None, device))


def phone_fields_missing(data, need_id, device):
    """Under LOCK, before the press and again in the hold that applies it: the 400 (press_fields_missing) of an
    option's press (choice, choices or steps) from an enrolled device whose app gives back what it was shown
    (owner_devices.receipts) that lacks fleet or version, or a choice without its action, or None: such an app sends
    them with every press, in the app too, so a press without them is a resend of an older one (a retry of a refused
    press), never applied. Its options are not resolved before this check."""
    if need_id is None or device is None or not isinstance(data, dict):
        return None
    pressed = [k for k in ("choice", "choices", "steps") if data.get(k) is not None]
    if not pressed:
        return None
    needed = ("fleet", "version") + (("action",) if "choice" in pressed else ())
    if all(k in data for k in needed):
        return None
    row = q1("SELECT receipts FROM owner_devices WHERE device=?", (device,))
    if not row or not row["receipts"]:
        return None
    return (400, refusal_words.answer("press_fields_missing"))


def phone_refused(body, **more):
    """The 409 of a press that the hub did not apply: the phone opens the current question."""
    return (409, dict(body, open_current=True, **more))


def phone_replay(old, data, need, device, client):
    """Under LOCK: the answer to a press whose request_id recorded an answer of this card (old, its ui_requests row):
    the first answer again, with replayed true and nothing applied, when it is the same press (phone_pressed) from the
    same place (owner_place) and client; else 409 command_reused_content. It reads no option of the card as it is
    now, so a retry after a change of the card gets its receipt."""
    if old["pressed"] is None or old["pressed"] != phone_pressed(data) or old["device"] != owner_place(device) or \
            old["client"] != client:
        return (409, refusal_words.answer("command_reused_content"))
    had = [r["id"] for r in q("SELECT id FROM attachments WHERE message=? ORDER BY id", (old["request_id"],))]
    read_at = q1("SELECT read_at FROM events WHERE id=?", (old["event_id"],))
    return (200, dict(ok=True, request_id=old["request_id"], event_id=old["event_id"], created=old["created"],
                      read_at=read_at["read_at"] if read_at else None, replayed=True, client=client, edited=False,
                      message_request_id=old["request_id"], recipient=old["recipient"], replaces_request_id=None,
                      attachments=had, chosen=need["chosen"], mentions=mentions_read(old["mentions"]),
                      skills=message_skills_read(old["skills"])))


def phone_key_refused(device, device_key, where):
    """Under LOCK: the 403 (not_owner_device) of a request of the enrolled device `device` whose key, the one that the
    route checked (device_key, its SHA-256: Handler.ui_device_key), is no longer that name's enrolled key, or None. A
    new key of the same name (enroll_device) or the name's removal can come while the request waits for LOCK, after
    the route's check, and the name alone reads the new setup's rows (Hugo's point 1, T-13970). None for no device
    (the owner's computer and a connected app); a device with no key given is refused. where: the address of the
    request for the words, or "cloud-unix"."""
    if device is None:
        return None
    row = q1("SELECT sha256 FROM owner_devices WHERE device=?", (device,))
    if row and isinstance(device_key, str) and hmac.compare_digest(row["sha256"], device_key):
        return None
    return (403, refusal_words.answer("not_owner_device", address=where or device))


def phone_decision_refusal(data, need_id, device, client=None, device_key=None):
    """Under LOCK, before anything of the press is applied: its refusal (status, body), its replay (200), or None. The
    fleet is this hub's own record (kv fleet_id), never a destination that the press names; the ping is the hub's own
    row of this generation, matched by its random word and not by its id alone, and its window starts at the row's
    making. A press of a request_id that recorded an answer of this card is its replay (phone_replay), whatever changed
    since, or a refusal. device_key: the SHA-256 of the key that the route checked for device (phone_key_refused),
    which a replay and a write need to be still that name's."""
    if not phone_decided(data) or need_id is None:
        return None
    moved = phone_key_refused(device, device_key, None)
    if moved:
        return moved
    if data.get("db") != kv_get("db_id"):
        return phone_refused(refusal_words.answer("hub_changed"))
    if "fleet" in data and data["fleet"] != kv_get("fleet_id"):
        return phone_refused(refusal_words.answer("fleet_mismatch"))
    need = q1("SELECT * FROM needs WHERE id=?", (need_id,))
    if not need:
        return None                     # the route's own 404
    old = q1("SELECT * FROM ui_requests WHERE request_id=? AND need_id=?", (str(data.get("request_id")).lower(), need_id))
    if old:
        return phone_replay(old, data, need, device, client)
    # a replaced card has its answer too (the replace writes both): it is a changed question, never "Already answered"
    if "replaced_by" in need.keys() and need["replaced_by"]:
        return phone_refused(refusal_words.answer("need_changed"))
    if need["answer"] is not None:
        return phone_refused(refusal_words.answer("request_answered"), answered_at=need["answered"])
    if "version" in data and data["version"] != decision_version(need):
        return phone_refused(refusal_words.answer("need_changed"))
    choice = data.get("choice")
    if "action" in data:
        options = need_options(need)
        if isinstance(choice, bool) or not isinstance(choice, int) or not 0 <= choice < len(options) or \
                options[choice] != data["action"]:
            return phone_refused(refusal_words.answer("need_changed"))
    if "ping" in data:
        # this hub's ping of this card to this device, of these records (a copy's rows have another db, and a twin's
        # row of the same id another token), within its window. Only a card's own ping offers buttons: a reply's
        # never does (ping_buttons)
        # an id below 1 or beyond SQLite's signed 64 bits names no row, and is refused as one (Hugo, T-14095 and
        # T-14106)
        ping = q1("SELECT * FROM pings WHERE id=?", (data["ping"],)) if 1 <= data["ping"] <= SQLITE_INT_MAX else None
        token = ping["token"] if ping and "token" in ping.keys() else None
        if not ping or ping["kind"] != "needs" or ping["item"] != need_id or ping["device"] != device or \
                ping["db"] != kv_get("db_id") or not token or \
                not hmac.compare_digest(token, str(data.get("ping_token"))) or \
                now() >= ping["created"] + PHONE_PRESS_WINDOW:     # the sender's bound (send_ping)
            return phone_refused(refusal_words.answer("need_expired"))
        # its notice offered buttons, of the version that it sent: an older ping with a newer version is no press of
        # what the notice showed
        if not ping["buttons"] or not phone_buttons_ok(need):
            return phone_refused(refusal_words.answer("need_not_on_phone"))
        if ping["version"] != data.get("version"):
            return phone_refused(refusal_words.answer("need_changed"))
    return None


def phone_receipt(request_id):
    """The receipt of a recorded answer to a card, or None."""
    row = q1("SELECT request_id, need_id, created FROM ui_requests WHERE request_id=? AND need_id IS NOT NULL",
             (request_id,))
    if not row:
        return None
    return {"request_id": row["request_id"], "need": row["need_id"], "state": "recorded", "at": row["created"],
            "replayed": False}


def phone_receipted(data, need_id, got):
    """phone_submit's answer, with the receipt of a recorded press that named its decision (phone_decided)."""
    if need_id is None or not phone_decided(data) or not isinstance(got, tuple) or got[0] != 200 or \
            not isinstance(got[1], dict) or not got[1].get("request_id"):
        return got
    with LOCK:
        receipt = phone_receipt(got[1]["request_id"])
    if receipt is None:
        return got
    return (200, dict(got[1], receipt=dict(receipt, replayed=bool(got[1].get("replayed")))))


def phone_receipt_read(request_id, device, device_key=None):
    """GET /ui/mobile/requests/<request_id>: whether an answer of this request arrived, for a phone whose response was
    lost. Only the place that sent it reads it (ui_requests.device), with the key that the route checked still that
    name's (device_key, phone_key_refused): any other gets `none`. It writes nothing."""
    try:
        if str(uuid.UUID(request_id)) != request_id.lower():
            raise ValueError()
    except (ValueError, AttributeError):
        return (400, {"error": "request_id must be a UUID"})
    request_id = request_id.lower()
    with LOCK:
        row = q1("SELECT device FROM ui_requests WHERE request_id=? AND need_id IS NOT NULL", (request_id,))
        receipt = phone_receipt(request_id) if row and row["device"] == owner_place(device) and \
            not phone_key_refused(device, device_key, None) else None
    return (200, receipt or {"request_id": request_id, "state": "none"})
