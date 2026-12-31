# hub/ui_routes.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the owner's apps'
# routes of Handler (UiRoutes, a base of Handler).

import base64, canvas_assistant, cloud_hub, cloud_recovery, contextlib, diagnostics, hashlib, hmac, json, lifecycle, math, oauth_server
import os, push, re, refusal_words, releases, shutil, sqlite3, threading, time, uuid


def owner_list_limit(query, filters, default, maximum):
    """Common options of the Release B task and knowledge lists. Both reads require the caller's generation."""
    if not query.get("db") or query["db"] != kv_get("db_id"):
        raise Refusal(409, code="hub_changed")
    if query.keys() - filters - {"db", "limit", "clean_hidden", "mcp_pack"}:
        raise Refusal(400, "Unknown list parameter.")
    owner_read_flag(query, "clean_hidden")
    if "mcp_pack" in query and query["mcp_pack"] != "2":
        raise Refusal(400, "mcp_pack must be 2")
    return owner_read_number(query, "limit", 1, maximum) if "limit" in query else default


PAGES_LIST_MOST = 200               # GET /ui/pages: the artifacts of one answer, which is also what no limit gives
PAGES_LIST_BYTES = 1_500_000        # and its bytes as they go out, below the 2,097,152 that the Mac app reads of one
PAGES_LIST_LOOKED = 2_000           # and about how many it looks at, when it refuses most of them (pages_shown)
PAGES_LIST_AGAIN = 5                # and how often a first part reads its rows again, when a write came between them
PAGES_CURSOR = re.compile(r"([0-9]{1,12}(?:\.[0-9]{1,20})?)-([1-9][0-9]{0,17})-([0-9]{1,18})")


def owner_list_item(row, query, where):
    """Mask a whole item before the optional display filter. Keep counts for this item only until it fits."""
    safe = scrub(row)
    shown = OwnerShown(query.get("clean_hidden") == "1", where)
    shown.masked = safe != row
    return shown.walk(safe), shown


def owner_list_page(query, limit, rows, cursor, field, **page):
    """Pack in cursor order, even when the response has two lists. Each trial includes the cursor and its own
    metadata. Defer a whole item to the next page if possible. Knowledge has no smaller view of one entry."""
    shown = OwnerShown(query.get("clean_hidden") == "1", "a list")
    page.update(db=query["db"], more=False, applied=sorted(query.keys() - {"db"}))
    page[cursor] = None
    if shown.clean:
        page["_mcp_meta"] = shown.meta()
    for i, (name, item, counts) in enumerate(rows[:limit]):
        more = i + 1 < len(rows)
        trial = dict(page, more=more)
        trial[name] = page[name] + [item]
        trial[cursor] = item[field] if more else None
        if shown.clean:
            shown.add(counts)
            trial["_mcp_meta"] = shown.meta()
        if "mcp_pack" in query and owner_read_bytes(trial) > OWNER_PACK_MOST:
            if i:
                break
            if name == "tasks":
                task_list_preview(trial, item)
            return trial
        page = trial
    return page


def task_list_preview(page, item):
    """One oversized task. Reserve the actual response with empty previews before spending the remaining bytes.
    A long hold can itself exhaust the budget. Only in that case use its task-detail previews too."""
    cut = item["fields_truncated"] = []
    previews = []
    for part, keys, prefix in ((item, ("title", "outcome", "waiting_on"), ""),
                               (item.get("hold") or {}, ("note", "detail", "blocking_reason"), "hold.")):
        texts = [key for key in keys if isinstance(part.get(key), str) and part[key]]
        for key in sorted(texts, key=lambda k: owner_read_bytes(part[k]), reverse=True):
            if owner_read_bytes(part[key]) <= 1500 and owner_read_bytes(page) <= OWNER_PACK_MOST:
                break
            cut.append(prefix + key)
            previews.append((part, key, part[key], prefix + key))
            part[key] = ""
        if owner_read_bytes(page) <= OWNER_PACK_MOST:
            break
    room = OWNER_PACK_MOST - owner_read_bytes(page)
    empty = owner_read_bytes("")
    for i, (part, key, text, label) in enumerate(previews):
        part[key] = owner_read_cut(text, min(1500, room // (len(previews) - i) + empty))
        if part[key] == text:
            cut.remove(label)
        room -= owner_read_bytes(part[key]) - empty


def task_list_delivery(row):
    """Cancellation also stamps delivered. Only a requester check decides acceptance."""
    if row["state"] == "canceled":
        return "canceled"
    if row["accepted"] == 1:
        return "accepted"
    if row["accepted"] == 0:
        return "rejected_by_requester"
    if row["state"] in TERMINAL:
        return "delivered_awaiting_review" if row["delivered"] is not None else "none"
    return "in_progress"


def task_list_rows(query, limit):
    """Newest first. Read the task and its last open hold together. A resume filter can skip a whole batch,
    so continue until the next eligible task proves there is another page, or the records end."""
    import datetime
    terms, args = [], []
    if "state" in query:
        states = set(query["state"].split(","))
        if states - set(TERMINAL) - {"submitted", "working", "input-required", "auth-required"}:
            raise Refusal(400, "Separate task statuses with commas.")
        terms.append("t.state IN (" + ",".join("?" for _ in states) + ")")
        args.extend(states)
    for name in ("held", "resumable"):
        if name in query and query[name] not in ("true", "false"):
            raise Refusal(400, f"Choose whether to enable {name}.")
    if "held" in query:
        terms.append("h.id IS NOT NULL" if query["held"] == "true" else "h.id IS NULL")
    elif query.get("resumable") == "true":
        terms.append("h.id IS NOT NULL")
    for name, column in (("agent", "owner"), ("requester", "requester")):
        if name in query:
            terms.append(f"t.{column}=?")
            args.append(query[name])
    activity = "COALESCE(h.confirmed,h.created,t.last_activity,t.created)"
    if "day" in query:
        if "since" in query:
            raise Refusal(400, "Choose a day or a start date.")
        zone = goal_settings()[2]
        try:
            day = query["day"]
            if day == "today":
                date = datetime.datetime.fromtimestamp(now(), zone).date()
            else:
                date = datetime.date.fromisoformat(day)
                if date.isoformat() != day:
                    raise ValueError()
        except ValueError:
            raise Refusal(400, "Choose today or enter a date in YYYY-MM-DD format.") from None
        start = datetime.datetime.combine(date, datetime.time(), zone)
        end = (start + datetime.timedelta(days=1)).timestamp() if date != datetime.date.max else start.timestamp() + 86400
        terms.append(activity + ">=? AND " + activity + "<?")
        args.extend((start.timestamp(), end))
    if "since" in query:
        if not SQLITE_NUMBER.fullmatch(query["since"]) or not math.isfinite(float(query["since"])):
            raise Refusal(400, "Enter a valid start date and time.")
        terms.append(activity + ">=?")
        args.append(float(query["since"]))
    before = owner_read_number(query, "before", 1, OWNER_READ_MAX) if "before" in query else None
    columns = ("id", "title", "owner", "requester", "state", "outcome", "accepted", "waiting_on", "created",
               "started", "last_activity", "delivered", "checked_at", "attempt")
    hold_keys = ("id", "kind", "by", "note", "detail", "state", "created", "confirmed", "attempt")
    sql = ("SELECT " + ", ".join("t." + k for k in columns) + ", t.goal_id, " +
           ", ".join(f"h.{k} AS hold_{k}" for k in hold_keys) +
           " FROM tasks t LEFT JOIN holds h ON h.id=(SELECT id FROM holds WHERE task=t.id AND state<>'released' "
           "ORDER BY id DESC LIMIT 1)")
    result = []
    with state_moment():
        while True:
            where = terms + (["t.id<?"] if before is not None else [])
            params = args + ([before] if before is not None else [])
            batch = read_rows(sql + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY t.id DESC LIMIT ?",
                              params + [limit + 1])
            for row in batch:
                hold = None
                if row["hold_id"] is not None:
                    hold = {k: row["hold_" + k] for k in hold_keys}
                    hold.update(hold_resume_status(row["id"], rows=(row, hold)))
                if "resumable" in query and bool(hold and hold["can_resume"]) != (query["resumable"] == "true"):
                    continue
                result.append(dict({k: row[k] for k in columns}, delivery_state=task_list_delivery(row), hold=hold))
                if len(result) > limit:
                    return result
            if len(batch) <= limit:
                return result
            before = batch[-1]["id"]


class UiRoutes:
    """The routes of the owner's apps (ui_*) and what only they use: methods of Handler, which
    takes them as its first base. Each one runs as a method of Handler (self is its request)."""


    def ui_owner_key(self):
        """POST /ui/owner/key {sha256?, proof?} (owner feature owner_key): the owner's computer registers the SHA-256
        of the key that it made, in place of any earlier one. It comes from that computer's address and before the
        computer has a key, so owner_allowed cannot apply; the address alone registers nothing. Without `proof` the
        hub writes a one-time value into a file of its own server and answers with that file's path
        (owner_key_proof). With `proof`, that value, read over the computer's own SSH connection to the hub's
        server, and `sha256`, the hub keeps the SHA-256: from then on every owner route asks for the key. A cloud hub
        has no SSH: its first boot keeps the key (bootstrap-owner.json), so this answers cloud_root_step_refusal."""
        if cloud_mode():
            return self.json(*cloud_root_step_refusal())
        if not address_of("owner"):
            return self.json(503, {"error": "The owner’s connection address hasn’t been set up yet."})
        if self.headers.get_all("Origin"):
            return self.json(403, {"error": "Open Founderizer to do this. This action isn’t available in a web browser."})
        if not self.allowed("owner", address_only=True):        # the one route that takes the address alone
            return
        if owner_key_path() is None:
            return self.json(409, {"error": "Founderizer has no saved key for the owner's computer."})
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self.json(415, {"error": "application/json required"})
        if len(self.body()) > 4096:
            return self.json(413, {"error": "There’s too much to send at once. Try sending less at a time."})
        data = self.form()
        extra = sorted(set(data) - {"sha256", "proof"})
        if extra:
            return self.json(400, {"error": f"unknown field {extra[0]}"})
        proof, digest = data.get("proof"), data.get("sha256")
        if proof is None:
            if digest is not None:
                return self.json(400, {"error": "sha256 comes with proof, in the second call"})
            try:
                path, expires = owner_key_proof()
            except OSError as e:
                log("hub", f"the one-time value of a key registration could not be written: {type(e).__name__}")
                return self.json(500, {"error": "Founderizer couldn’t save the one-time value on its server."})
            return self.json(200, {"registered": False, "proof_file": path, "expires": expires},
                             {"Cache-Control": "no-store"})
        if not isinstance(digest, str) or not OWNER_KEY_SHA.fullmatch(digest):
            return self.json(400, {"error": "sha256 must be 64 lowercase hex characters"})
        if not owner_proof_taken(proof):
            return self.refuse_counted("owner", "owner_proof_mismatch",
                                       "this is not the one-time value of the file on the hub's server, or its time "
                                       "is over. Ask for a new one.")
        try:
            since = keep_owner_key(digest)
        except OSError as e:
            log("hub", f"the key of the owner's computer could not be kept: {type(e).__name__}")
            return self.json(500, {"error": "Founderizer couldn’t save the key on its server."})
        return self.json(200, {"registered": True, "since": since}, {"Cache-Control": "no-store"})

    def ui_owner_computer(self):
        """POST /ui/owner/computer {kind, can} (owner feature owner_computer, owner API 1.273): the owner's computer
        says that it is a Mac or a PC, and which names of OWNER_CAN its app can do. Only that computer, with its key
        (ui_allowed): a device is refused there, and so is a VM or a container on that computer. The hub keeps both
        beside the key (keep_owner_computer), so a hub that holds no key keeps the default, which is a Mac. A name
        that the hub does not know is dropped, and the same body twice writes nothing."""
        if not self.ui_allowed():
            return
        if owner_key() is None:     # also a hub with no folder for the key (owner_key_path)
            return self.json(409, {"error": "Founderizer has no saved key for the owner's computer."})
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self.json(415, {"error": "application/json required"})
        if len(self.body()) > 4096:
            return self.json(413, {"error": "There’s too much to send at once. Try sending less at a time."})
        data = self.form()
        extra = sorted(set(data) - {"kind", "can"})
        if extra:
            return self.json(400, {"error": f"unknown field {extra[0]}"})
        kind = data.get("kind")
        if not isinstance(kind, str) or kind not in OWNER_KINDS:
            return self.json(400, {"error": "Choose Mac or Windows."})
        if not isinstance(data.get("can"), list):
            return self.json(400, {"error": "Enter a list of names."})
        can = can_names(data["can"])
        try:
            wrote = keep_owner_computer(hashlib.sha256((self.bearer() or "").encode()).hexdigest(), kind, can)
        except OSError as e:
            log("hub", f"what the owner's computer is could not be kept: {type(e).__name__}")
            return self.json(500, {"error": "Founderizer couldn’t save the owner’s computer type."})
        if wrote is None:           # another key came since this call's check: that key's rule answers
            if self.owner_key_allowed():
                self.json(409, {"error": "The key file changed during the request. Send it again."})
            return
        if wrote:
            log("owner", f"the owner's computer says that it is a {OWNER_KINDS[kind]}, and that its app can do: "
                         f"{', '.join(can) or 'none of the names'}")
            changed()               # it lives outside the records: the apps' GET /ui/wait wakes for it
        return self.json(200, {"owner_computer": owner_computer(), "changed": wrote}, {"Cache-Control": "no-store"})

    def ui_owner_devices(self, query):
        """GET /ui/owner/devices (owner feature mobile): the owner's devices, their keys and their open codes."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") not in (None, generation):
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            rows = device_rows(self.client_address[0], caller_device=self.request_device())
        return self.json(200, {"db": generation, "devices": rows, "limit": OWNER_DEVICE_LIMIT},
                         {"Cache-Control": "no-store"})

    # ---- the connected apps (the build specification of the MCP address, section 3): the owner's Mac only. A phone
    # gets device_not_allowed, because /ui/connect is not in DEVICE_PATHS. In this release each one answers 409
    # (CAPP_NOT_HERE) after ui_allowed: no fleet can turn the feature on yet (capp_allowed).
    def ui_connect(self, query):
        """GET /ui/connect: whether connected apps are on, the public address, the open connections and the gate."""
        if not self.ui_allowed():
            return
        if not capp_allowed():
            return self.json(409, {"error": CAPP_NOT_HERE})
        generation = kv_get("db_id")
        if query.get("db") not in (None, generation):
            return self.json(409, refusal_words.answer("hub_changed"))
        return self.json(200, scrub(dict(capp_view(), db=generation)), {"Cache-Control": "no-store"})

    def ui_connect_code(self):
        """POST /ui/connect/code {level}: the owner's one-time code for one sign-in of a connected app. The hub keeps
        no code, so a repeat gives code null: make a new code."""
        def read(data):
            if not capp_allowed():
                raise Refusal(409, CAPP_NOT_HERE)
            self.only(data, ("level",))
            if data.get("level") not in oauth_server.LEVELS:
                raise ValueError("Choose View only or Allow actions.")
            owners_own_hand(self, CONNECT_CODE_HAND, "POST /ui/connect/code")     # before the feature turns on
            return {"level": data["level"]}
        return self.ui_command("connect/code", read, lambda body: capp_new_code(body["level"]), keep=hide_device_code)

    def ui_connect_revoke(self, connection):
        """POST /ui/connect/<id>/revoke: the owner ends one connection."""
        def read(data):
            if not capp_allowed():
                raise Refusal(409, CAPP_NOT_HERE)
            self.only(data, ())
            if not re.fullmatch(r"[1-9][0-9]{0,17}", connection):
                raise ValueError("Enter the connection number.")
            return {"connection": int(connection)}
        return self.ui_command(f"connect/{connection}/revoke", read,
                               lambda body: capp_owner_revoke(body["connection"]))

    def ui_connect_settings(self):
        """POST /ui/connect/settings {on}: hub.connect in team.json. Off ends every connection."""
        def read(data):
            if not capp_allowed():
                raise Refusal(409, CAPP_NOT_HERE)
            self.only(data, ("on",))
            if not isinstance(data.get("on"), bool):
                raise ValueError("Choose whether to turn this setting on or off.")
            return {"on": data["on"]}
        # a stop ends the connections before its commit: no new one may come between the two
        return self.ui_command("connect/settings", read, lambda body: save_connect(body["on"]), kit=True)

    def ui_owner_device(self):
        """POST /ui/owner/devices: save or remove one owner device. The owner's Mac only."""
        def read(data):
            base = self.integration_base(data, ("device", "label", "address", "delete"))
            device = data.get("device")
            if not isinstance(device, str) or not ENTRY_ID.fullmatch(device):
                raise ValueError("Use 2 to 31 characters for the device name. Use only lowercase letters a–z, numbers "
                                 "0–9 and hyphens.")
            if data.get("delete") not in (None, True):
                raise ValueError("delete must be true or absent")
            if data.get("delete"):
                return {"base_sha256": base, "device": device, "delete": True}     # a removal links nothing
            owners_own_hand(self, OWNER_DEVICE_HAND, "POST /ui/owner/devices")
            label, address = data.get("label"), data.get("address")
            if not isinstance(label, str) or not 1 <= len(label.strip()) <= 40 or "\n" in label:
                raise ValueError("Enter a label of 1 to 40 characters on one line.")
            if not isinstance(address, str) or not address.strip():
                raise ValueError("Enter this device’s address on your private network.")
            return {"base_sha256": base, "device": device, "label": label.strip(), "address": address.strip()}
        return self.ui_command("owner/devices", read, save_owner_device, kit=True)

    def ui_owner_new_code(self):
        """POST /ui/owner/devices/code (owner feature device_by_code): one enrollment code for a phone that team.json
        does not hold yet. The hub keeps no code, so a repeat gives code null."""
        def read(data):
            self.only(data, ())
            owners_own_hand(self, OWNER_DEVICE_HAND, "POST /ui/owner/devices/code")
            return {}
        return self.ui_command("owner/devices/code", read, lambda body: new_phone_code(), keep=hide_device_code)

    def ui_owner_device_code(self, device):
        """POST /ui/owner/devices/<device>/code: one enrollment code for that device. The hub keeps no code."""
        def read(data):
            self.only(data, ())
            if not ENTRY_ID.fullmatch(device):
                raise ValueError("Use 2 to 31 characters for the device name. Use only lowercase letters a–z, numbers "
                                 "0–9 and hyphens.")
            owners_own_hand(self, OWNER_DEVICE_HAND, "POST /ui/owner/devices/<device>/code")
            return {"device": device}
        return self.ui_command(f"owner/devices/{device}/code", read, lambda body: new_device_code(device),
                               keep=hide_device_code)

    def ui_owner_device_certify(self, device):
        """POST /ui/owner/devices/<device>/certify (owner feature door_calls): the owner key's certificate of that
        phone's signing key, which the owner's Mac signs once the HMAC of its QR's one-time value matched the key. A
        phone cannot call it: its one write under /ui/owner/devices is its push token."""
        def read(data):
            self.only(data, ("statement", "signature"))
            if not ENTRY_ID.fullmatch(device):
                raise ValueError("Use 2 to 31 characters for the device name. Use only lowercase letters a–z, numbers "
                                 "0–9 and hyphens.")
            if not isinstance(data.get("statement"), str) or not isinstance(data.get("signature"), str) or \
                    len(data["statement"]) > 2048 or len(data["signature"]) > 512:
                raise ValueError("The owner needs to confirm this phone’s security key.")
            return {"statement": data["statement"], "signature": data["signature"]}
        return self.ui_command(f"owner/devices/{device}/certify", read,
                               lambda body: certify_device(device, body["statement"], body["signature"]))

    def ui_owner_device_recovery(self, device):
        """POST /ui/owner/devices/<device>/recovery (owner feature recovery_copy): the recovery code, sealed on the
        owner's Mac to that phone's own recovery key. A phone cannot call it: it reads its copy and confirms it."""
        def read(data):
            self.only(data, ("sealed",))
            if not ENTRY_ID.fullmatch(device):
                raise ValueError("Use 2 to 31 characters for the device name. Use only lowercase letters a–z, numbers "
                                 "0–9 and hyphens.")
            sealed = data.get("sealed")
            try:
                raw = base64.b64decode(sealed, validate=True) if isinstance(sealed, str) else b""
            except ValueError:
                raw = b""
            if not 65 + 12 + 16 < len(raw) <= 1024:
                raise ValueError("Use the protected copy of your recovery code.")
            if secret_hit(sealed):          # command_run reads the body for a login, and the body has no box
                raise Refusal(422, code="login_as_text")
            boxes.append(sealed)
            return {"sealed_sha256": hashlib.sha256(sealed.encode()).hexdigest()}
        boxes = []                          # the receipt keeps the box's digest alone, and a repeat sends the same box
        return self.ui_command(f"owner/devices/{device}/recovery", read,
                               lambda body: save_recovery_copy(device, boxes[0]))

    def ui_owner_device_recovery_read(self, device, query):
        """GET /ui/owner/devices/<device>/recovery (owner feature recovery_copy): the sealed copy that waits for that
        phone, to that phone alone, from its own address and with its own key."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        if self.request_device() != device:
            return self.json(403, {"error": "a phone reads its own copy, from its own address"})
        row = q1("SELECT sealed FROM owner_device_recovery WHERE device=?", (device,))
        return self.json(200, {"device": device, "sealed": row["sealed"] if row else None},
                         {"Cache-Control": "no-store"})

    def ui_owner_device_recovery_held(self, device):
        """POST /ui/owner/devices/<device>/recovery/held (owner feature recovery_copy): that phone holds the code."""
        def read(data):
            self.only(data, ("sealed_sha256",))
            if self.request_device() != device:
                raise Refusal(403, "a phone says this of its own copy, from its own address")
            if "sealed_sha256" not in data:     # a phone of before: its receipt's body as before 1.436, so that a
                return {"device": device}       # request_id that it sends again after this release gets its answer
            digest = data["sealed_sha256"]      # null too is refused: it would delete whatever box the hub holds
            if not (isinstance(digest, str) and HEX64.fullmatch(digest)):
                raise ValueError("sealed_sha256 is the SHA-256 of the box that the phone opened: 64 lower-case hex "
                                 "characters")
            return {"device": device, "sealed_sha256": digest}
        return self.ui_command(f"owner/devices/{device}/recovery/held", read,
                               lambda body: recovery_held(device, body.get("sealed_sha256")))

    def ui_owner_device_push(self, device):
        """POST /ui/owner/devices/<device>/push (owner feature push): the phone's push token, from that phone itself,
        and its own key for what a ping says (sealed_push). The owner's Mac has no push token, and one device never
        sets another's. The hub keeps the key once, with the token: the command's record keeps only its SHA-256.
        Under LOCK, before it writes, the key that the route checked must still be the name's (phone_key_refused): a
        registration that waited while the name took a new key (enroll_device) would put its token, its seal and its
        receipts over the new setup's (Hugo's point 1, T-14001). The Refusal drops command_run's claim. The same check
        runs under LOCK before the request_id's receipt is read (current), so a repeat that waited while the name took a
        new key gets 403 and not the first result; and a claim of an ended setup (PUSH_CLAIM_ENDED) gets 403, also from
        the new setup with the same body (Hugo's point 2, T-14019)."""
        given = {}
        route = f"owner/devices/{device}/push"

        def read(data):
            self.only(data, ("token", "environment", "seal", "receipts"))
            if self.request_device() != device:
                raise Refusal(403, "a device gives its own push token, from its own address")
            token, environment, seal = data.get("token"), data.get("environment"), data.get("seal")
            if not isinstance(token, str) or not push.DEVICE_TOKEN.fullmatch(token):
                raise ValueError("token must be the device token that Apple gave the app, in lowercase hexadecimal")
            if environment not in PUSH_ENVIRONMENTS:
                raise ValueError("Choose Production or Development.")
            given["key"] = self.ui_device_key()         # the key that ui_allowed checked, as phone_submit holds it
            body = {"device": device, "token": token, "environment": environment}
            if "receipts" in data and not isinstance(data["receipts"], bool):    # 1 == True; null is no boolean
                raise ValueError("receipts is true for an app that gives back what a ping showed with each press")
            if data.get("receipts"):            # owner feature phone_answer_receipts: its pings may carry buttons
                body["receipts"] = True
            if seal is not None:
                push.seal_key(seal)
                given["seal"] = seal
                body["seal"] = hashlib.sha256(seal.encode()).hexdigest()
            return body
        def current(old=None):
            where = "cloud-unix" if getattr(self, "cloud_socket", False) else self.client_address[0]
            if self.ui_device != device or phone_key_refused(device, given.get("key"), where) or \
                    (old is not None and old["route"] == route and old["body"] == PUSH_CLAIM_ENDED):
                raise Refusal(403, code="not_owner_device", names={"address": where})

        def save(body):
            current()
            return save_push_token(device, body["token"], body["environment"], given.get("seal"),
                                   body.get("receipts", False))
        return self.ui_command(route, read, save, before=current)

    def ui_owner_enroll(self):
        """POST /ui/owner/enroll: the device takes its key with the one-time code that the owner read on the Mac. It
        comes from the device's own address, before that device has a key, so the owner rule above cannot apply. From
        a device's address the code is that device's own or the open code for a new phone (enroll_device); from an
        address that no device has, only the open code for a new phone (enroll_new_device)."""
        if self.headers.get_all("Origin"):
            return self.json(403, {"error": "Open Founderizer to do this. This action isn’t available in a web browser."})
        device = self.request_device()
        if device is None and not q1("SELECT 1 FROM owner_device_codes WHERE device=? AND used IS NULL AND expires>?",
                                     (NEW_DEVICE, now())):
            return self.json(403, refusal_words.answer("not_owner_device", address=self.client_address[0]))
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self.json(415, {"error": "application/json required"})
        if len(self.body()) > 4096:
            return self.json(413, {"error": "There’s too much to send at once. Try sending less at a time."})
        try:
            signing = device_signing(self.form())      # checked first, so that a wrong one burns no code
            kind = device_kind(self.form())             # and so is the kind of app (owner API 1.149)
            if device is None:          # a phone that the owner's Mac added with a code alone (device_by_code)
                with kit_lock():        # it commits team.json, in the turn of the hub's writes (KIT)
                    result = enroll_new_device(self.client_address[0], self.form().get("code"), signing, kind,
                                               bucket=self.source_bucket())
            else:
                result = enroll_device(device, self.form().get("code"), signing, kind, self.client_address[0])
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        return self.json(200, result, {"Cache-Control": "no-store"})

    def ui_mobile(self, query):
        """GET /ui/mobile (owner feature mobile): the phone's own read, with an ETag, so that an unchanged fleet
        costs one empty answer. The whole snapshot of /ui/state is too much for a phone. It carries the change token
        (live_changes) of the moment that its rows are of, for the phone's GET /ui/wait; the tag leaves it out."""
        if not self.ui_allowed():
            return
        self.draws_heard()              # what this app draws (owner API 1.285)
        code, result, headers = phone_mobile(query, self.draws_app())
        if code == 200 and self.headers.get("If-None-Match") == headers["ETag"]:
            return self.send(304, b"", headers=headers)
        return self.json(code, result, headers)

    def ui_mobile_chat(self, agent, query):
        """GET /ui/mobile/chat/<agent>: one agent's conversation, one page at a time (phone_chat)."""
        if not self.ui_allowed():
            return
        return self.json(*phone_chat(agent, query, self.draws_app()))

    def ui_mobile_ended(self, query):
        """GET /ui/mobile/ended: the head of every ended task (phone_ended)."""
        if not self.ui_allowed():
            return
        return self.json(*phone_ended(query))

    def ui_ask(self, first, query):
        """GET /ui/mobile/asks/<id>?db=<generation>: the card of one ask of the owner's, for the Mac and the phone
        (ask_card); under /ui/mobile, so a phone's credential reaches it (DEVICE_PATHS). A read of another generation
        is 409, as the phone's other reads are."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        return self.json(*ask_card(first))

    def ui_device_key(self):
        """After ui_allowed said yes for an enrolled device (ui_device): the SHA-256 of the key that device_allowed
        checked, which the request's replay, write and receipt read hold that name's enrolment to under LOCK
        (phone_key_refused); None for the owner's computer."""
        token = self.bearer() if self.ui_device is not None else None
        return hashlib.sha256(token.encode()).hexdigest() if token else None

    def ui_mobile_request(self, request_id, query):
        """GET /ui/mobile/requests/<request_id>?db=<generation> (owner feature phone_answer_receipts): whether the
        answer of this request arrived, for a phone whose response was lost (phone_receipt_read). Under /ui/mobile, so
        a phone's credential reaches it (DEVICE_PATHS); a read of another generation is 409."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        return self.json(*phone_receipt_read(request_id, self.ui_device, device_key=self.ui_device_key()))

    def ui_mobile_task(self, task_id, query):
        """GET /ui/mobile/task/<id>: one task in full, with its notes after the cursor, its holds and its outcomes
        (phone_task)."""
        if not self.ui_allowed():
            return
        return self.json(*phone_task(task_id, query))

    def ui_attachment_upload(self, query):
        """POST /ui/attachments (owner feature attachments): one file, before the message that carries it. Its own
        request_id makes it idempotent, so a repeat is one file and never a second one."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed_sending"))
        client = self.headers.get("X-Fleet-Client", "").strip()
        if not client or len(client) > 128:
            return self.json(400, {"error": "X-Fleet-Client is required (at most 128 characters)"})
        request_id = str(self.headers.get("X-Fleet-Request-Id", "")).strip().lower()
        try:
            if str(uuid.UUID(request_id)) != request_id:
                raise ValueError()
        except (ValueError, AttributeError):
            return self.json(400, {"error": "X-Fleet-Request-Id must be a UUID"})
        mime = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        data = self.body()
        mime = attachment_type(data, mime)      # owner API 1.361: text of any name goes up as text
        try:
            attachment_check(data, mime)
            # Any text that the file's bytes give holds no registered login either, searched as a chat app's file is
            # (owner_file_checked). Until 21 November 2026 only a text type was searched (attachment_check), so a
            # PNG's text chunk, a PDF's page or a Word file's words could carry one of his logins into a chat, where
            # an agent's session reads it.
            owner_file_checked(data)
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        name = attachment_name(self.headers.get("X-Fleet-Name", ""), mime)
        digest, t0 = attachment_write(data, mime), now()
        # the row keeps where it came from with its label: the enrolled device that ui_allowed found by its address
        # and its key, or the owner's computer (owner_place). A label is the client's own claim, so the message, the
        # answer or the steer that takes the file must come from the same place too (owner_upload_rows), and so must a
        # repeat
        place = owner_place(self.ui_device)
        with LOCK:
            # the key that ui_allowed checked must still be the name's, before the write and before a repeat: an
            # upload that waited while the name took a new key (enroll_device) would leave the old setup's file, or
            # its receipt, to the new one (phone_key_refused; Vera's B1, T-14018)
            moved = phone_key_refused(self.ui_device, self.ui_device_key(),
                                      "cloud-unix" if getattr(self, "cloud_socket", False) else self.client_address[0])
            if moved:
                return self.json(*moved)
            try:
                with write_tx():
                    row_id = DB.execute("INSERT INTO attachments(id,request_id,name,mime,size,sha256,created,client,"
                                        "device) VALUES(?,?,?,?,?,?,?,?,?)",
                                        (unused_id("attachments"), request_id, name, mime, len(data), digest, t0,
                                         client, place)).lastrowid
                fresh = attachment_view(DB.execute("SELECT * FROM attachments WHERE id=?", (row_id,)).fetchone())
            except sqlite3.IntegrityError:
                old = DB.execute("SELECT * FROM attachments WHERE request_id=?", (request_id,)).fetchone()
                if not old or (old["sha256"], old["mime"], old["client"], old["device"]) != \
                        (digest, mime, client, place) or not attachment_same_name(old["name"], name, mime):
                    return self.json(409, refusal_words.answer("command_reused_file"))
                return self.json(200, dict(ok=True, replayed=True, **attachment_view(old)))
        log("owner", f"attachment A-{row_id} {mime} {len(data)} bytes from {client}")
        return self.json(200, dict(ok=True, replayed=False, **fresh))      # a fresh upload is never kept yet

    def ui_attachment_file(self, attachment_id, query):
        """GET /ui/attachments/<id> (owner feature attachments): the bytes, for the owner's own apps.

        An owner device reads the file of a chat that it reads: one that a message carries, as GET /ui/state and
        GET /ui/mobile/chat/<agent> show it. An upload that no message carries yet is in none of its routes (the
        device keeps its own copy until it sends), so it gets the answer of a file that is not there."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        if not re.fullmatch(r"[1-9][0-9]*", attachment_id):
            return self.json(400, {"error": "Choose a valid attachment."})
        row = q1("SELECT * FROM attachments WHERE id=?", (int(attachment_id),))
        # the device that ui_allowed checked: kv_get and q1 wait for LOCK, and a device that the owner removed in
        # that wait would read as the owner's computer, which opens every file
        if row and self.ui_device is not None and not (
                row["message"] and (q1("SELECT 1 FROM ui_requests WHERE request_id=?", (row["message"],)) or
                                    q1("SELECT 1 FROM steers WHERE request_id=?", (row["message"],)))) and not (
                row["report"] is not None and q1("SELECT 1 FROM owner_reports WHERE id=?", (row["report"],))) and \
                not (row["need"] is not None and q1("SELECT 1 FROM needs WHERE id=?", (row["need"],))):
            row = None          # CHAT-APPS.md 20: a file that an agent's report carries is in a chat that it reads,
            #                     (owner API 1.223) a steer's file is in the steers of GET /ui/state, and (owner API
            #                     1.285) the picture of an item is in that item's `pictures`
        if not row:
            return self.json(404, {"error": "Couldn’t find this attachment."})
        data = attachment_bytes(row)
        if data is None:
            return self.json(410, {"error": "This file is no longer available in Founderizer."})
        # owner API 1.361: the name that an app saves, and text served as text that nothing runs
        return self.send(200, data, attachment_served_type(row["mime"]),
                         {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                          "X-Fleet-SHA256": row["sha256"],
                          "Content-Disposition": f'attachment; filename="{row["name"]}"'})

    def ui_attachment_keep(self, attachment_id):
        """POST /ui/attachments/<id>/keep (owner feature attachment_knowledge): keep one file he attached past the
        ninety days, or stop keeping it. `{request_id, db, keep}`, keep true or false.

        The mark is the whole of it -- the same `kept` column and the same ATTACH_GOING condition that a file kept
        as knowledge uses -- and `knowledge` stays null, because this file became nothing. That is the point: a
        screenshot, a mockup, a zip or a PDF cannot become a knowledge file (knowledge is text that
        search_knowledge reads), and until now his only way to keep one was to hold the original himself. Nothing
        reads the file to decide any of this: a file from the owner is data, never instructions (RULES.md), and
        here that is held by construction, because keeping is a mark on a row and nothing opens the bytes.

        `keep: false` is the way back, and this route has it on purpose. A kept file never leaves that folder, the
        folder is in no copy, and the bytes may be 25 MiB (ATTACH_MAX), so without it one press would be
        unmakeable from the app and the only way out would be a shell on the hub machine -- which is the one thing
        this product promises he never needs. `knowledge` is left exactly as it stands, whichever way he presses:
        the knowledge file is its own object with its own add and its own delete, and this route neither writes one
        nor removes one. So a file kept as knowledge can stop being kept too, and its words stay in his copy."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "keep"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            if not isinstance(data.get("keep"), bool):
                raise ValueError("Choose whether to keep this file after 90 days or let it expire.")
            if not re.fullmatch(r"[1-9][0-9]{0,17}", attachment_id):
                raise ValueError("Choose one of the files you attached.")
            return {"attachment": int(attachment_id), "keep": data["keep"]}

        def act(body):
            aid, keep = body["attachment"], body["keep"]
            row = q1("SELECT * FROM attachments WHERE id=?", (aid,))
            if not row:
                raise Refusal(404, f"You didn't attach the file A-{aid}.")
            if bool(row["kept"]) == keep:
                raise Refusal(409, f"A-{aid} is already saved as {row['knowledge']}." if row["knowledge"] else
                              f'A-{aid} is {"already marked to keep" if keep else "not marked to keep"}.')
            if keep and not attachment_on_disk(row):
                raise Refusal(410, f"A-{aid} is no longer available in Founderizer.")
            with transaction():
                DB.execute("UPDATE attachments SET kept=? WHERE id=?", (now() if keep else None, aid))
            log("owner", f"A-{aid} is {'kept past the ninety days' if keep else 'no longer kept'}")
            row = q1("SELECT * FROM attachments WHERE id=?", (aid,))
            return {"attachment": aid, "kept": attachment_view(row)["kept"], "going": attachment_going(aid, now())}
        return self.ui_command("attachment_keep", read, act)

    def attachment_file(self, token):
        """GET /attachment/file/<token>: one use of the line that read_attachment or read_output gave. The token is the
        right: no owner key and no agent key. 404 for an unknown, a used or an old token, when its task ended, and when
        its agent left the fleet. A line of the fleet manager's session has no task."""
        here = self.link_here(ATTACH_LINKS.get(token))      # before the lock, and before the link is taken
        with ATTACH_LOCK:
            link = ATTACH_LINKS.pop(token, None) if here else None
        t = q1("SELECT state, attempt FROM tasks WHERE id=?", (link["task"],)) if link and link["task"] else None
        if not link or link["ends"] < now() or link["agent"] not in agents() or \
                (link["task"] and (not t or t["state"] in TERMINAL or t["attempt"] != link["attempt"])):
            return self.send(404, "This link is not valid: it was used, it ended, or its task ended.\n",
                             "text/plain; charset=utf-8")
        if link.get("output"):          # read_output's line: a task's file in the hub's store, or on the ref
            # a file that left the task's folder since then goes to nobody, also while another task holds the same
            # bytes (outputs_remove, a later send), or the history of the configuration ref does
            tid = parse_task(link["path"])
            if link["output"].startswith("blob:"):
                held = read_row("SELECT 1 FROM task_output_files WHERE task=? AND path=?", (tid, link["path"]))
            else:                       # the ref still holds this path with this id, and is still the task's folder
                ref = tref(tid)
                held = any((e[2], e[4]) == (link["output"], link["path"]) for e in
                           task_output_entries(tid, ref, link["path"][len(f"outputs/{ref}/"):]) or ())
            data = output_bytes(link["output"]) if held else None
            if data is None:
                return self.send(404, "This file is no longer on the hub.\n", "text/plain; charset=utf-8")
            log(link["agent"], f"{link['path']} to {link_reader(link)}: {len(data)} bytes")
            return self.send(200, data, "application/octet-stream",
                             {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                              "Content-Disposition": f'attachment; filename="{link["path"].rpartition("/")[2]}"'})
        row = q1("SELECT * FROM attachments WHERE id=?", (link["attachment"],))
        # the file that the line named: until 29 November 2026 an id came back after a delete (ID_FLOOR_TABLES), and
        # its new file was another one
        data = attachment_bytes(row) if row and row["sha256"] == link.get("sha256", row["sha256"]) else None
        if data is None:
            return self.send(404, "This file is no longer on the hub.\n", "text/plain; charset=utf-8")
        log(link["agent"], f"attachment A-{row['id']} to {link_reader(link)}: {len(data)} bytes")
        # the agent's own command names the file it writes (read_attachment): its real name here too
        return self.send(200, data, attachment_served_type(row["mime"]),
                         {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                          "Content-Disposition": f'attachment; filename="{row["name"]}"'})

    def attachment_upload(self, token):
        """POST /attachment/file/<token> (CHAT-APPS.md 20): one use of the line that attach_file gave. The token is the
        right: no owner key and no agent key. The bytes are checked (chat_file_check) before the hub keeps them, and
        the answer names the file that a message can carry. A file that the check refuses leaves nothing, and its line
        is used; a file of more than 25 MB is refused before the hub reads it, and its line stays open."""
        plain = "text/plain; charset=utf-8"
        here = self.link_here(CHAT_FILE_UPLOADS.get(token))     # before the lock, and before the line is taken
        with ATTACH_LOCK:
            link = CHAT_FILE_UPLOADS.pop(token, None) if here else None
        if not link or link["ends"] < now() or link["agent"] not in agents():
            return self.send(404, "This upload line is not valid: it was used, or it ended. Call attach_file for a new "
                                  "one.\n", plain)
        agent, data = link["agent"], self.body()
        try:
            chat_file_check(data, link["mime"])
        except Refusal as e:
            log(agent, f"attach_file: refused a {CHAT_FILE_KINDS[link['mime']]} of {len(data)} bytes ({e.status})")
            return self.send(e.status, f"Not taken: {str(e).rstrip('.')}. Nothing is on the hub. Call attach_file for a new line.\n",
                             plain)
        digest, t0 = attachment_write(data, link["mime"]), now()
        with transaction():
            aid = DB.execute("INSERT INTO attachments(id,request_id,name,mime,size,sha256,created,client,agent,"
                             "device) VALUES(?,?,?,?,?,?,?,?,?,?)",
                             (unused_id("attachments"), str(uuid.uuid4()), link["name"], link["mime"], len(data),
                              digest, t0, f"agent/{agent}", agent, NO_OWNER_PLACE)).lastrowid
        log(agent, f"attach_file A-{aid}: a {CHAT_FILE_KINDS[link['mime']]} of {len(data)} bytes")
        size = chat_file_size(len(data))
        return self.send(200, f"A-{aid} {link['name']} ({CHAT_FILE_KINDS[link['mime']]}, {size}) is on the hub for one "
                              f"hour. Give A-{aid} in files of the message that sends it.\n", plain)

    def ui_tasks(self, query):
        """GET /ui/tasks. The owner's computer and an enrolled device see the same task and hold fields."""
        if not self.ui_allowed():
            return
        try:
            limit = owner_list_limit(query, {"state", "held", "resumable", "agent", "requester", "day", "since",
                                             "before"}, 30, 100)
            tasks = task_list_rows(query, limit)
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        with logins_held(secret_key()):
            rows = [("tasks", *owner_list_item(task, query, "a task")) for task in tasks]
        page = owner_list_page(query, limit, rows, "next_before", "id", tasks=[])
        return self.json(200, page, {"Cache-Control": "no-store"})

    def ui_tasks_older(self, query):
        """GET /ui/tasks/older: the blocks of the ended tasks that a window read of the state leaves out, or one of them
        (older_read; owner API 1.254)."""
        if not self.ui_allowed():
            return
        return self.json(*older_read(query))

    def ui_repo_work(self, query):
        """GET /ui/repo-work: the tasks of one repository's handed-off and delivered branches (repo_work_read; Local
        Work Bridge, api/changes/local_work_bridge.md). The owner's computer and an enrolled device, that path only."""
        if not self.ui_allowed():
            return
        return self.json(*repo_work_read(query))

    def ui_older(self, query):
        """GET /ui/older: the blocks of the Needs-you items, the reports or the messages that a window read of the state
        leaves out, or one of them (rows_read; owner API 1.258)."""
        if not self.ui_allowed():
            return
        return self.json(*rows_read(query, self.draws_app()))

    def ui_briefing(self, query):
        """GET /ui/briefing (SPEC-V34 3.A3.1): compact fleet_overview in one call, bounded for every caller
        (briefing_read). Owner only: device no."""
        if not self.ui_allowed():
            return
        return self.json(*briefing_read(query, self.draws_app()))

    def ui_command_read(self, request_id, query):
        """GET /ui/commands/<request_id> (SPEC-V34 3.A2.2, the page command): what became of one owner command, read
        and never run (command_read). Owner only: device no. The generation first, as for every read that needs one
        (also for a request_id that is no UUID); then the request_id, a UUID that the hub takes in any case, as
        ui_command does; then clean_hidden, 0 or 1. X-Fleet-Client is the caller's label (at most 128 characters, as
        on a command): a receipt is only for the client that sent the command, and an absent label matches none."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            if str(uuid.UUID(request_id)) != request_id.lower():
                raise ValueError()
        except (ValueError, AttributeError):
            return self.json(400, {"db": generation, "error": "request_id must be a UUID"})
        clean = query.get("clean_hidden")
        if clean not in (None, "0", "1"):
            return self.json(400, {"db": generation, "error": "clean_hidden must be 0 or 1"})
        client = (self.headers.get("X-Fleet-Client") or "").strip()
        if len(client) > 128:
            return self.json(400, {"db": generation, "error": "X-Fleet-Client has at most 128 characters"})
        return self.json(*command_read(request_id.lower(), client or None, generation, clean == "1"))

    def ui_state(self):
        if not self.ui_allowed():
            return
        self.draws_heard()
        query = self.route()[1]
        if query.get("head") == "1":
            return self.json(200, scrub(state_head(repo_address(), self.draws_app())))
        if "since" in query and not self.cursor_valid(query):
            return
        answer = self.cursor_answer(query)
        # A read with since (feature ui_state_stream) is no-store; one without has the headers that it always had.
        return self.json(200, answer, {"Cache-Control": "no-store"} if "since" in query else None)

    def cursor_valid(self, query):
        """The cursor of GET /ui/state and /ui/stream: a sequence number, and the database that it is of (db) when it
        is above 0, so that a cursor of another database never reads as one of this (feature ui_state_stream)."""
        raw = query.get("since", "")
        if not raw.isascii() or not raw.isdigit() or len(raw) > 19 or int(raw) > 2**63 - 1:
            self.json(400, {"error": "Enter a whole number of 0 or more for the starting point."})
            return False
        if int(raw) > 0 and not query.get("db"):
            self.json(400, {"error": "db is required with a since above 0"})
            return False
        return True

    def cursor_answer(self, query):
        if "since" in query:
            delta = cursor_delta(query, self.draws_app())
            if delta is not None:
                return delta
        cursor_flush_external()
        if query.get("view") == "mobile":
            result = phone_mobile({}, self.draws_app())[1]
        else:
            result = self.state_snapshot(query)
        if "since" in query:
            result["reset"] = True
        return result

    def stream_authorized(self):
        # The request passed ui_allowed(). Check its binding again before writing each frame.
        token = self.bearer()
        if getattr(self, "cloud_socket", False):
            cert = getattr(self, "_cloud_cert", None)
            if not cert or not cloud_device_still_valid(self.ui_device, cert["tbs_sha256"]):
                return False
            if self.ui_device is not None:
                return device_key_matches(self.ui_device, token)
            return not unplaced("owner") and owner_key_matches(token)
        if cloud_mode() or not address_of("owner"):     # C-M4: no stream of a cloud hub's port is the owner's
            return False
        src = self.client_address[0]
        if self.ui_device is not None:
            return owner_device_at(src) == self.ui_device and device_key_matches(self.ui_device, token)
        return address_of("owner") == src and not unplaced("owner") and (
            owner_key_matches(token) if token is not None else owner_key() is None)

    def ui_stream(self, query):
        """GET /ui/stream?since=&db= (feature ui_state_stream): the owner state's changes from the cursor `since` on, as
        server-sent events, until the hub stops, the key that opened it goes, or a newer stream of the same key ends it
        (STREAMS_PER_KEY). It holds a place of a long wait (Handler.waits_long), as GET /ui/wait does."""
        if not self.ui_allowed() or not self.cursor_valid(query):
            return
        if not cursor_on():
            return self.json(503, {"error": "Founderizer can’t find where the last update stopped."})
        self.draws_heard()
        key = ("owner",) if self.ui_device is None else ("device", self.ui_device)
        self.stream_ended = False
        if self.command != "HEAD":      # before its head goes: a client that has the head has a stream that counts
            with CHANGES:
                held = STREAMS.setdefault(key, [])
                over = max(0, len(held) + 1 - STREAMS_PER_KEY)
                for older in held[:over]:
                    older.stream_ended = True       # an app that opened it again, or another of the same key
                del held[:over]
                held.append(self)
                CHANGES.notify_all()
        try:
            self.answered = self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            if self.command != "HEAD":
                self.stream_frames(dict(query))
        finally:
            with CHANGES:
                held = STREAMS.get(key, [])
                if self in held:
                    held.remove(self)
                if not held:
                    STREAMS.pop(key, None)

    def stream_frames(self, query):
        """The frames of one stream. A frame goes when a commit of the area `state` or `apps` (a tool call) came
        (changed), as a wake of GET /ui/wait: WAIT_GATHER seconds after it, so that the commits of one action are one
        frame, and STREAM_GAP seconds after the frame before at the soonest. A write of `activity` (a usage reading)
        wakes nothing: its rows go with the next frame, at STREAM_HEARTBEAT at the latest; a `quiet` write (a check-in)
        has none. With nothing new, a keepalive. A frame whose rows did not change (seq is since) still tells the app's
        pages to read their own routes again, as a wake did. Nothing is held while it waits: not LOCK, and no row is
        written."""
        def ended():
            return STOPPING.is_set() or self.stream_ended

        with CHANGES:
            sent = CHANGE["state"]
        last = -STREAM_GAP
        deadline = time.monotonic() + STREAM_HEARTBEAT
        while not ended():
            # Read before the snapshot: a commit between the read and the wait makes the wait end at once.
            with CHANGES:
                observed = CHANGE["state"]
            answer = self.cursor_answer(query)
            if not self.stream_authorized() or ended():
                return
            if answer["reset"] or answer["seq"] != int(query["since"]) or observed != sent:
                # a snapshot in parts (json_text), so that other threads run between them; no part has a newline
                text = json_text(answer) if answer["reset"] else json.dumps(answer, separators=(",", ":"))
                self.wfile.write(b"event: delta\ndata: " + text.encode() + b"\n\n")
                query.update(since=str(answer["seq"]), db=answer["db"])
                sent, last = observed, time.monotonic()
                deadline = last + STREAM_HEARTBEAT
            elif time.monotonic() >= deadline:
                self.wfile.write(b": keepalive\n\n")
                deadline = time.monotonic() + STREAM_HEARTBEAT
            self.wfile.flush()
            with CHANGES:
                woke = CHANGES.wait_for(lambda: ended() or CHANGE["state"] != observed,
                                        max(0, deadline - time.monotonic()))
                if woke and not ended():        # the rest of the burst, and the gap after the frame before
                    CHANGES.wait_for(ended, max(WAIT_GATHER, last + STREAM_GAP - time.monotonic()))

    def state_snapshot(self, query):
        plain_rows = {}
        repository = repo_address()     # before LOCK: its first reading asks git
        # Owner API 1.254: with tasks=window the answer holds the tasks that have not ended and the ended ones of the
        # newest ids, with the rows of the five tables of those tasks, and `older_tasks`, which says where the others
        # are (older_read). Without it, or on a hub whose marks are not in place, every task is in this answer.
        window = OLDER["on"] and query.get("tasks") == "window"
        # Owner API 1.258: with rest=window the answer holds the Needs-you items that are open and the items, reports
        # and messages of the newest keys, and `older_rows`, which says where the others are (rows_read); its duties
        # carry their cases without their steps. Without it, or on a hub whose marks are not in place, every row.
        rest = ROWS["on"] and query.get("rest") == "window"
        app = self.draws_app()
        with state_moment() as (token, at):
            # The rows, the token and the team of one moment (state_moment): LOCK is held for that moment only. A write
            # after it is not in this answer, and it moves the token past this answer's (live_changes). What this app
            # gets of artifacts is of the same moment: a word that it or the computer says during the read is either
            # in this answer and its `seq`, or after both, so the next delta resets for it (app_draws' watch).
            pages, pictured = pages_for(app), pictures_for(app)
            result = {"schema_version": 1, "db": kv_get("db_id"), "time": at, "token": token,
                      "manager_flag": manager_flag_shown(),
                      "manager_warning": manager_warning(),
                      "ui_features": app_features(pages), "repository": repository, **teams_state()}
            sequence = cursor_seq()
            before = older_before() if window else None
            reads = {table: read for table, _, read in OLDER_TABLES}
            for table, key in (("tasks", "tasks"), ("notes", "notes"),
                               ("prompts", "permissions"), ("holds", "holds"), ("outcomes", "outcomes")):
                if not window:
                    plain_rows[key] = q(f"SELECT * FROM {table} ORDER BY id")
                elif table == "tasks":
                    plain_rows[key] = window_tasks(before)
                else:
                    plain_rows[key] = window_rows(reads[table], before)
                result[key] = None          # its place in the answer: its rows become dicts after the lock
            befores = {name: rows_before(name) for name in ROW_LISTS} if rest else {}
            needs = rows_window("needs", befores["needs"]) if rest else q("SELECT * FROM needs ORDER BY id")
            needs_read = need_reads() if needs else None    # with no item it reads nothing more, as before
            result["needs"] = None          # its place: a view of rows read here, made after the lock
            agents_read = agent_reads()     # each table once for all the agents
            result["agents"] = [agent_view(name, config, agents_read) for name, config in agents().items()]
            conf = chat_apps()
            if rest:
                # the files of those messages here, and the files of the guidance of the answer once its rows are read
                messages = rows_window("messages", befores["messages"])
                files = q("SELECT * FROM attachments WHERE message IN (SELECT request_id FROM ui_requests WHERE "
                          "rowid >= ? OR rowid < 0) ORDER BY id", (befores["messages"],))
                report_files = q("SELECT * FROM attachments WHERE report >= ? OR report < 0 ORDER BY id",
                                 (befores["reports"],))
                report_pages = page_links_window(befores["reports"]) if pages else []
                outbound = q(f"{ROWS_OUT} AND (report >= ? OR report < 0) GROUP BY report)", (befores["reports"],))
                reports = rows_window("reports", befores["reports"])
            else:
                messages = q("SELECT u.*,e.read_at FROM ui_requests u JOIN events e ON e.id=u.event_id "
                             "ORDER BY u.created,u.request_id")
                files = q("SELECT * FROM attachments WHERE message IS NOT NULL ORDER BY id")
                report_files = q("SELECT * FROM attachments WHERE report IS NOT NULL ORDER BY id")    # CHAT-APPS.md 20
                report_pages = page_links_window() if pages else []
                outbound = q("SELECT * FROM chat_out WHERE id IN (SELECT MAX(id) FROM chat_out WHERE kind='message' "
                             "AND report IS NOT NULL GROUP BY report)")
                reports = q("SELECT * FROM owner_reports ORDER BY id")
            # owner feature message_about: the titles of the tasks that those messages are about, in one read for all
            # of them, and in none when no message is about one
            about_named = message_about_reads(messages)
            grant_records = q("SELECT ts, resource, agent, level, by FROM resource_grants")      # owner API 1.236
            grant_team = team_read()            # the team of this moment, for the titles of those records' resources
            work = owner_work(grant_team)       # R22: the marks of the owner's Mac's own work, of this moment's team
            result["messages"] = result["reports"] = None      # their places: they are made after the lock
            owner_asks = owner_asks_rows(at)        # owner feature ask_follow_ups: "Asked by me", last in the answer
            result["chat_apps"] = {"paused": chat_paused(), "problems": chat_problems()}
            goals = q("SELECT * FROM goals ORDER BY id")
            goals_read = goal_reads() if goals else None    # each table once for all the goals, and none for no goal
            result["goals"] = [goal_view(g, goals_read) for g in goals]
            duties = q("SELECT * FROM responsibilities ORDER BY id")
            duties_read = duty_reads() if duties else None
            result["responsibilities"] = None   # its place: views of rows read here, made after the lock
            steers = window_rows(reads["steers"], before) if window else \
                q("SELECT s.*, e.read_at FROM steers s JOIN events e ON e.id=s.event_id ORDER BY s.id")
            if rest:                    # the files of that guidance, which the whole state reads with `files`
                steered = sorted({r["request_id"] for r in steers})
                for chunk in (steered[i:i + 500] for i in range(0, len(steered), 500)):
                    files += q(f"SELECT * FROM attachments WHERE message IN ({','.join('?' * len(chunk))})", chunk)
                files = sorted({r["id"]: r for r in files}.values(), key=lambda r: r["id"])
            result["steers"] = None     # its place: views made after the lock, with the files of `files`
            result["secrets"] = [dict(r) for r in q("SELECT id,COALESCE(label,'Registered login') AS label FROM secrets ORDER BY id")]
            parks = parked_until()
            since = task_since(parks, agents_read)
            # owner API 1.330: the open holds for each task's `limit`, from the state's one read of agent_limits; a
            # read with no AgentReads reads them here, in the lock, as task_since does
            task_holds = (agents_read.held, agents_read.usage) if agents_read is not None else \
                (limit_reads(q)[0], NOT_READ)
            turns = task_turns()
            # Local Work Bridge (section 3.5.3, R3-S5): each task's handed-off and delivered branches, of this moment
            repo_refs = tasks_repo_refs(None if not window else [r["id"] for r in plain_rows["tasks"]])
            # a window holds a task without the tasks that it is a part of: from_conversation walks through these
            above = tasks_above(plain_rows["tasks"]) if window else {}
            if window:
                result["older_tasks"] = older_head(before)
            if rest:                    # its place: made after the lock, with the values of the team
                result["older_rows"] = None
                counted = {name: rows_counted(name, befores[name]) for name in ROW_LISTS}
                team_reads = {name: rows_team_reads(name) for name in ROW_LISTS}
        # A row holds its own values, so this needs no lock. On the first fleet the tasks were 977 KB of the state's
        # 1.70 MB, and in a copy of its database making their rows into dicts took 2.1 ms of each read's hold of the
        # lock (10 November 2026).
        for key, got in plain_rows.items():
            result[key] = [dict(r) for r in got]
        for task in result["tasks"]:            # owner API 1.117: until when its agent parked it, on that task only
            task["title"] = owner_task_title(task)      # W1 4: a run's card name, for the owner's apps only
            # owner API 1.330: the hold that keeps it waiting, from the one read of agent_limits (AgentReads)
            task["limit"] = held_task_limit(task, task_holds[0], usage=task_holds[1])
            if task["id"] in parks:
                task["parked_until"] = parks[task["id"]]
            if since.get(task["id"]) is not None:    # owner API 1.237: since when it is in its state
                task["since"] = since[task["id"]]
            if task["id"] in turns:             # owner API 1.147, 1.148: whether its session works on it now, and
                task["works"] = turns[task["id"]]["works"]      # what its running turn does
                if turns[task["id"]]["doing"]:
                    task["doing"] = turns[task["id"]]["doing"]
            if task["id"] in repo_refs:         # only a task with a row: a task with none reads as before
                task["repo_refs"] = repo_refs[task["id"]]
        # Owner API 1.231 (feature steer_files): whether a person's conversation opened the task or a task that it is
        # a part of, by contact_session's own walk. That session can open the file of a steer of its task
        # (owner_file_refused), so the person can get what the file says: the owner's app offers no file there. Every
        # task is in this answer, or its tasks above it were read with it (`above`, for a window), so the walk reads
        # these rows and nothing else.
        task_rows = {task["id"]: task for task in result["tasks"]}
        for task in result["tasks"]:
            task["from_conversation"] = conversation_opened(task["id"], lambda i: task_rows.get(i) or above.get(i))
        # The needs, the messages, the reports and the duties from the rows read in the lock, after it too: with the
        # rows that they were given, these views read nothing themselves (11 November 2026).
        result["needs"] = [need_view(r, needs_read, pictured=pictured) for r in needs]
        result["responsibilities"] = [duty_view(r, reads=duties_read) for r in duties]
        if rest:                                # owner API 1.258: no reader of the window reads a case's steps
            for duty in result["responsibilities"]:
                for case in duty["cases"] + duty["joined"] + [duty["last_case"] or {}]:
                    case.pop("steps", None)
        attached = {}                           # owner feature attachments: the files of each message
        for r in files:
            attached.setdefault(r["message"], []).append(attachment_view(r))
        result["messages"] = message_views(messages, attached, conf, about_named)
        # owner API 1.223: a steer's files are linked by its request_id as a message's are, so `files` has them too
        result["steers"] = [steer_view(r, attached.get(r["request_id"], [])) for r in steers]
        result["reports"] = report_views(reports, report_files, outbound, report_grants(reports, grant_records, grant_team), report_pages)
        if rest:
            result["older_rows"] = {name: rows_head(name, befores[name], counted[name],
                                                    rows_team(name, team_reads[name], conf, grant_team, pages,
                                                              pictured))
                                    for name in ROW_LISTS}
        catalog = knowledge_shown()             # a read that fails lists the catalog that the hub read last
        if catalog is not None:
            result["knowledge"] = [knowledge_public(k) for k in catalog]
        # Keys, ciphertext, helper jobs, raw worker queues and runtime configuration are excluded.
        # Also mask old text if a login was registered after that text was stored. scrub makes each dict and list of
        # the answer new, so it can be written in parts (InParts).
        # Owner API 1.273: after the moment, so a change of the key's file that this answer does not hold moves the
        # token past this answer's (keep_owner_computer, then changed()), and the app's GET /ui/wait wakes for it; and
        # last, so that every key of before keeps its place and its bytes (test_state_read).
        result["owner_computer"] = owner_computer()
        # Owner API 1.275: last too; the Mac's door round starts at once for each new value (DoorAccess.roundDue)
        result["door_grant_waits"] = door_grant_waits()
        # owner feature ask_follow_ups: his list, after every key of before; its answers cut after the mask
        result["owner_asks"] = owner_asks
        # R22: after them, the marks on which the owner's Mac starts its work with the owner key (owner_work)
        result["owner_work"] = work
        if cloud_mode():                # B-50 (feature cloud_mtls): the pending reclaim's countdown, pins and checkpoint
            result["cloud_reclaim"] = cloud_reclaim_view()
        result["seq"] = sequence        # feature ui_state_stream: the cursor
        # What scrub masks now, read once: for the answer, for its base (state_kept), and for `mask`, the mark of these
        # logins (cursor_mask), which goes after the scrub and is no text of the state.
        logins = secret_key()
        with logins_held(logins):
            answer = scrub(result)
        answer["mask"] = cursor_mask(logins)
        owner_asks_cut(answer["owner_asks"])
        # Owner API 1.370 (feature state_changes): the changes since the reader's window, or the whole window with the
        # id of this one, after scrub and with no LOCK held (state_answer). Only for a read of the Mac's shape, both
        # windows, which keeps no history; and a HEAD, which gets no body, keeps no window.
        if "since" in query or query.get("changes") != "1" or self.command == "HEAD" or not (window and rest):
            return InParts(answer)
        return state_answer(answer, query.get("base"), logins)

    def ui_machines(self, query):
        """Machine status, Fleet revision and update state for every agent (owner API 1.2). The Release B form
        (SPEC-V34 B3.2, machines_read_form) pages the rows by agent name; clean_hidden=1 alone keeps the answer of
        before and adds step 2 and `_mcp_meta`."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            form = machines_read_form(query)
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        with LOCK:
            desired, rows = machine_rows()
        answer = owner_b_scrub(dict(db=generation, desired_revision=desired, machines=rows), form)
        return self.json(200, answer if form is None else machines_read(answer, form), {"Cache-Control": "no-store"})

    def ui_machine_check(self, agent):
        """Check this machine now: the helper runs its usual status collection at once (no AI turn, no change)."""
        def act(body):
            if agent not in agents():
                raise Refusal(404, code="no_such_agent")
            return start_machine_check(agent)
        return self.ui_command(f"machines/{agent}/check", lambda data: {"agent": agent}, act)

    def ui_machine_signin(self, agent):
        """POST /ui/machines/<agent>/signin: start this machine's own runtime sign-in (owner feature machine_signin).
        The provider's flow runs on that machine; the hub only passes the link and the code along."""
        def read(data):
            runtime = data.get("runtime")
            if not (isinstance(runtime, str) and runtime):
                raise ValueError("Choose Claude or ChatGPT.")
            if not isinstance(data.get("replace", False), bool):
                raise ValueError("Choose whether to replace the existing item.")
            # `renew` (owner feature signin_renew) keeps the sign-in until the owner approved the new one
            if not isinstance(data.get("renew", False), bool):
                raise ValueError("renew is true or false.")
            if data.get("renew") and (data.get("replace") or runtime not in RENEW_RUNTIMES):
                raise ValueError("Only a Claude sign-in can be renewed, and with the same account.")
            # `replace` is the owner asking for a DIFFERENT account of this provider: the runtime is signed out
            # first and signed in again, as one job. It is part of the command's body, so a repeat of the same
            # request_id is the same request and a change of mind is a new one.
            return {"agent": agent, "runtime": runtime, "replace": bool(data.get("replace", False)),
                    **({"renew": True} if data.get("renew") else {})}

        return self.ui_command(f"machines/{agent}/signin", read, lambda body: start_machine_login(
            agent, body["runtime"], replace=body["replace"], renew=body.get("renew", False)))

    def ui_machine_signin_code(self, agent):
        """POST /ui/machines/<agent>/signin/code: the code the provider gave the owner, for the machine to type into
        its own sign-in. The hub holds it in memory for one reader and writes it nowhere: what the owner-command
        record keeps of this call is the code's SHA-256, so a repeat of the same request_id is still recognised
        while the code itself is in no row, no result and no log line."""
        passing = {}

        def read(data):
            code = data.get("code")
            if not (isinstance(code, str) and code):
                raise ValueError("Enter the code your provider gave you.")
            # `via` (owner feature signin_renew): "return" for a code that came back to the owner's computer from
            # Claude's page by itself, which no program types, so it has a rule of its own (return_code_ok)
            via = data.get("via", "paste")
            if via not in ("return", "paste"):
                raise ValueError("via is return or paste.")
            # the machine's own rule (sign_in_code_ok), on the code exactly as it came: the apps trim what the owner
            # pastes, and the hub changes nothing in it. The runtime is the sign-in's, which give_login_code checks
            if via == "return" and not any(return_code_ok(runtime, code) for runtime in RENEW_RUNTIMES):
                raise ValueError(RETURN_CODE_WORDS)
            if via == "paste" and not any(sign_in_code_ok(runtime, code) for runtime in LOGIN_WANTS_CODE):
                raise ValueError(SIGN_IN_CODE_WORDS)
            passing["code"] = code
            return {"agent": agent, "code_sha256": hashlib.sha256(code.encode()).hexdigest(),
                    **({"via": via} if "via" in data else {})}

        return self.ui_command(f"machines/{agent}/signin/code", read, lambda body: give_login_code(
            agent, passing["code"], via=body.get("via", "paste")))

    def ui_machine_signin_cancel(self, agent):
        """POST /ui/machines/<agent>/signin/cancel: end the sign-in that runs for this agent's server account (owner
        feature machine_signin, T-13014). Its helper stops at its next look."""
        return self.ui_command(f"machines/{agent}/signin/cancel", lambda data: {"agent": agent},
                               lambda body: cancel_machine_login(agent))

    def ui_machine_update(self, agent):
        """Ask one machine's helper to update Fleet when it is idle. The helper never interrupts a task for it.
        Every agent's helper takes this route, the manager's too: `request_update` says why, and why it did not
        before. So the Update button that `/ui/health` draws beside a `machine_behind` warning works for the
        machine the warning names, whichever machine that is."""
        def read(data):
            return {"agent": agent}

        def act(body):
            if agents().get(agent) is None:
                raise Refusal(404, code="no_such_agent")
            desired = kit_revision(fresh=True)
            if not desired:
                raise Refusal(503, code="revision_unreadable")
            return {"agent": agent, "state": request_update(agent, desired), "desired_revision": desired}

        return self.ui_command(f"machines/{agent}/update", read, act)

    def ui_machine_manager(self, agent):
        """POST /ui/machines/<agent>/manager: ask this machine's helper to start the standing manager session
        (owner feature manager_start).

        The `manager_down` warning said "The manager session is not running. Start it again." and the app could
        offer nothing but that agent's own page, which is a place to look, not a thing to press (the owner,
        19 October 2026). Since that night the helper's own loop starts a missing session by itself
        (`fleet.manage`, `Helper.manager_gone`), so this is the owner's hand on the same switch: for a start that
        keeps failing, and for the ten seconds he does not want to wait.

        It asks and nothing more: the event only makes the start due, and the helper reads its windows again under
        the start lock, so a session that runs is never closed, replaced or fought over. So pressing it twice, or
        pressing it after the session came back, changes nothing. The standing session is the manager's alone, so
        the route refuses every other agent instead of asking a helper that has none.

        Since 16 November 2026 no button of the owner's apps sends it (the owner, of the band's Start the session:
        "useless"): the helper starts a missing session by itself within ten seconds and tries again at every round
        while its start fails, so this asks for the start that it makes anyway. It stays for the owner's own agent
        (`start_manager_session`)."""
        def read(data):
            return {"agent": agent}

        def act(body):
            if agents().get(agent) is None:
                raise Refusal(404, code="no_such_agent")
            if agents()[agent].get("role") != "manager":
                raise Refusal(409, "Only the manager can keep a session running between tasks.")
            emit(agent, "manager_start", "Start the manager session")
            log("owner", f"asked {agent} to start its manager session")
            return {"agent": agent, "state": "requested"}

        return self.ui_command(f"machines/{agent}/manager", read, act)

    # ---- the release channel (owner features releases and entitlement)
    def ui_releases(self, query):
        """GET /ui/releases: this fleet's revision, what the release channel last said, the releases it knows with
        their update runs, and the subscription it carries. The screen belongs to P3; this is all it reads."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            view = release_view()
        return self.json(200, scrub(dict(db=generation, time=now(), **view)), {"Cache-Control": "no-store"})

    def ui_release_check(self):
        """POST /ui/releases/check: ask the channel now. It records what it learned and changes nothing else. With
        `"take": true` (owner API 1.194), which the publisher's release job sends after each release that it sends to
        the early track and no app sends, a release that it finds and that no run has tried is then taken by the
        automatic sweep at its next tick, with that sweep's waits (release_sweep). Any other value is no `take`."""
        return self.ui_command("releases/check", lambda data: {"take": True} if data.get("take") is True else {},
                               lambda body: start_release_work(False, take=bool(body.get("take"))))

    def ui_release_update(self):
        """POST /ui/releases/update: the owner's one click. It answers as soon as the run has started, because the
        run takes minutes; GET /ui/releases carries its state and, when it fails, the reason."""
        return self.ui_command("releases/update", lambda data: {}, lambda body: start_release_work(True))

    def ui_release_auto(self):
        """POST /ui/releases/auto: automatic updates off, or on again (on is the default). A held release is not taken
        even with this on, because the hold is in the signed manifest."""
        def read(data):
            if not isinstance(data.get("automatic"), bool):
                raise ValueError("Choose whether to do this automatically.")
            return {"automatic": data["automatic"]}

        return self.ui_command("releases/auto", read, lambda body: set_releases_automatic(body["automatic"]))

    def ui_release_control_hold(self):
        """POST /ui/releases/control-hold (owner API 1.437, feature release_control_hold): the owner's release control
        hold on, or off (set_release_control_hold). The answer is at once: the hub sends the state to the control signer
        in a thread of its own, and sends it again until the signer takes it, a count of tries at most. It is the
        owner's alone: the fleet manager's class of it is owner (MANAGER_OPS), and no phone may send it (DEVICE_PATHS
        has no row for it)."""
        def read(data):
            if not isinstance(data.get("held"), bool):
                raise ValueError("Choose whether to put this on hold.")
            return {"held": data["held"]}

        return self.ui_command("releases/control-hold", read, lambda body: set_release_control_hold(body["held"]))

    def ui_release_entitlement(self):
        """POST /ui/releases/entitlement: the token the website issued for this fleet (PRODUCT.md 4.2). The hub
        keeps it as given and sends it to the channel as a bearer; nothing here refuses work when it expires.

        The token is a credential, so what the owner-command record keeps of this call is its SHA-256, as the
        sign-in code route does: the token itself is in no row of ui_controls, no result and no log line.

        While the row holds a licence of Founderizer for Teams (teams_kept), only such a licence of this fleet takes
        its place, as in the release poll: a token of another plan would turn Teams off with no signed word, a 409."""
        passing = {}

        def read(data):
            token = data.get("token")
            if not (isinstance(token, str) and token.strip()):
                raise ValueError("Enter the license issued for your team on the Founderizer website.")
            passing["token"] = token.strip()
            return {"token_sha256": hashlib.sha256(token.strip().encode()).hexdigest()}

        def act(body):
            if teams_kept() and not teams_token(passing["token"]):
                raise Refusal(409, "This license doesn't match your team's Founderizer Business license. Founderizer "
                                   "kept your current license.")
            try:
                return store_entitlement(passing["token"])
            except releases.Untrusted as e:
                raise Refusal(400, str(e)) from None

        return self.ui_command("releases/entitlement", read, act)

    def ui_company_view(self, query):
        """GET /ui/company (feature company, Founderizer for Teams; decisions D87, D88 and D90): the company's name and
        logo, which a member's app shows over the company's agents, from the Teams part company. teams_off while the
        fleet has no Teams, teams_part_missing while this hub has not loaded the part (need_teams)."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            part = teams_part("company", need=True)
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        return self.json(200, dict(part.company_view(), db=generation), {"Cache-Control": "no-store"})

    def ui_company(self):
        """POST /ui/company {"name", "png", "png128"} (feature company, Founderizer for Teams; decisions D87, D88, D90
        and D149): the owner sets or removes the company's name or its logo, in the Teams part company, and with the
        small logo its large one (png128, owner API 1.398, which the fixed feature company_large names: an app sends it
        only to a hub that lists that name, because a hub of before refuses an unknown field). A field that the request
        lacks stays as it is; the rules of each field are the part's (company_body). teams_off and teams_part_missing
        (need_teams) leave no record."""
        def read(data):
            part = teams_part("company", need=True)
            self.only(data, ("name", "png", "png128"))
            return part.company_body(data)

        def act(body):
            part = teams_part("company", need=True)
            with transaction():
                return part.company_write(body, now())
        return self.ui_command("company", read, act)

    def ui_company_layout_view(self, query):
        """GET /ui/company/layout (feature company_layout): persisted (x, y) node coordinates for the Living Company
        canvas, stored in SQLite (not team.json, not /ui/state). Filters to current agents of team.json."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            live = set(agents())
            rows = read_rows("SELECT agent, x, y, updated FROM company_layout ORDER BY agent")
        positions = {r["agent"]: {"x": r["x"], "y": r["y"], "updated": r["updated"]}
                     for r in rows if r["agent"] in live}
        return self.json(200, {"db": generation, "positions": positions}, {"Cache-Control": "no-store"})

    def ui_company_layout_save(self):
        """POST /ui/company/layout {"positions": {"<agent>": {"x", "y"} | null}, "reset": bool}: persist or clear
        Company canvas node coordinates in SQLite. Finite bounded coordinates only; unknown agents refused."""
        COORD_LIMIT = 100_000.0
        POSITIONS_MAX = 200

        def read(data):
            self.only(data, ("positions", "reset"))
            reset = data.get("reset", False)
            if not isinstance(reset, bool):
                raise ValueError("Choose whether to reset the positions.")
            raw = data.get("positions")
            if raw is None and not reset:
                raise ValueError("Set the agent positions or choose Reset.")
            parsed = {}
            if raw is not None:
                if not isinstance(raw, dict):
                    raise ValueError("positions must be an object mapping agent names to {x, y} or null")
                if len(raw) > POSITIONS_MAX:
                    raise ValueError(f"You can move up to {POSITIONS_MAX} agents at a time.")
                live = set(agents())
                for name, coord in raw.items():
                    if not isinstance(name, str) or name not in live:
                        raise ValueError(f"Couldn't find the agent {name}.")
                    if coord is None:
                        parsed[name] = None
                        continue
                    if not isinstance(coord, dict) or set(coord) != {"x", "y"}:
                        raise ValueError(f"For {name}, enter only the horizontal and vertical positions.")
                    x, y = coord["x"], coord["y"]
                    if type(x) not in (int, float) or type(y) not in (int, float) or \
                            not (math.isfinite(x) and math.isfinite(y)) or \
                            abs(x) > COORD_LIMIT or abs(y) > COORD_LIMIT:
                        raise ValueError(f"For {name}, enter a valid position. Both coordinates must be within ±"
                                         f"{int(COORD_LIMIT)}.")
                    parsed[name] = (float(x), float(y))
            return {"reset": reset, "positions": parsed}

        def act(body):
            t0 = now()
            with transaction():
                if body["reset"]:
                    DB.execute("DELETE FROM company_layout")
                for name, coord in body["positions"].items():
                    if coord is None:
                        DB.execute("DELETE FROM company_layout WHERE agent=?", (name,))
                    else:
                        DB.execute(
                            "INSERT INTO company_layout(agent, x, y, updated) VALUES(?, ?, ?, ?) "
                            "ON CONFLICT(agent) DO UPDATE SET x=excluded.x, y=excluded.y, updated=excluded.updated",
                            (name, coord[0], coord[1], t0),
                        )
                live = set(agents())
                rows = read_rows("SELECT agent, x, y, updated FROM company_layout ORDER BY agent")
            positions = {r["agent"]: {"x": r["x"], "y": r["y"], "updated": r["updated"]}
                         for r in rows if r["agent"] in live}
            return {"positions": positions}

        return self.ui_command("company/layout", read, act)

    # ---- servers (owner feature servers)
    def ui_servers(self, query):
        """The servers with their readings, availability and newest job, and the state of the newest join code. The
        Release B form (SPEC-V34 B3.3, servers_read_form) pages the servers and the apps by name, each list alone."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            form = servers_read_form(query)     # SPEC-V34 B3.3: None for the call of before
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        with LOCK:
            view = servers_view()
        answer = owner_b_scrub(dict(db=generation, time=now(), **view), form)
        return self.json(200, answer if form is None else servers_read(answer, form), {"Cache-Control": "no-store"})

    def ui_servers_join(self):
        """POST /ui/servers/join: a join code and its line, given once. The hub keeps neither: a repeat gives null. The
        server's name is its name in Tailscale, read at the join: a name that an older app sends is only the code's label,
        which that app finds the code by."""
        def read(data):
            kind, label, agent, runtime, chatgpt = (data.get(k) for k in ("kind", "name", "agent", "runtime", "chatgpt"))
            if cloud_mode():            # C-M3: a code for one named server at one private address, or C-M11's refusal
                if data.get("machine") is None and data.get("private_ip") is None:
                    raise cloud_root_step_refused()     # a join line that installs Tailscale on a server over SSH
                if kind != "linux" or agent is not None:
                    raise ValueError("Founderizer Cloud requires a Linux server. Connect the server before adding "
                                     "agents to it.")
                return cloud_join_input(data.get("machine"), data.get("private_ip"))
            if kind not in SERVER_KINDS:
                raise ValueError("Choose Linux or Mac.")
            if agent is not None and (kind != "mac" or not isinstance(agent, str) or not AGENT_NAME.match(agent)
                                      or agent in RESERVED_AGENT_NAMES or agent in agents()
                                      or runtime not in SWITCH_RUNTIMES):
                raise ValueError("agent is a new first agent of a Mac, on a runtime of a sitting")
            if agent is not None and fleet_own_name(agent):     # before the Mac's setup, which would stop on it later
                raise ValueError(f"Founderizer reserves the name {agent} for its own use on servers. Choose another "
                                 "name.")
            if chatgpt is not None and (agent is None or not isinstance(chatgpt, bool)
                                        or ("browser" not in RUNTIME_CAN[runtime] and not chatgpt)):
                raise ValueError("chatgpt says whether a Mac's sitting has ChatGPT: a runtime with no browser of its own has")
            return {"kind": kind, "name": label if isinstance(label, str) and SERVER_NAME.fullmatch(label) else "",
                    "agent": agent, "runtime": runtime if agent else None, "chatgpt": chatgpt}
        tags = None if cloud_mode() else join_tags()        # before LOCK: the status may take 5 seconds
        return self.ui_command("servers/join", read,
                               lambda body: new_cloud_join_code(body["machine"], body["private_ip"])
                               if body.get("cloud") else
                               new_join_code(body["kind"], body["name"], body["agent"], body["runtime"], tags,
                                             body["chatgpt"]),
                               keep=lambda result: dict(result, code=None, line=None))

    def ui_server_agent(self, server):
        """POST /ui/servers/<server>/agents: a new agent on an available server, or the install again after a failure."""
        def read(data):
            base, agent, runtime, role, parent = (data.get(k) for k in ("base_sha256", "agent", "runtime", "role",
                                                                        "reports_to"))
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            if not (isinstance(agent, str) and AGENT_NAME.match(agent)) or agent in RESERVED_AGENT_NAMES:
                raise ValueError("Use 2 to 31 characters. Start with a lowercase letter and use only a–z, 0–9 and "
                                 "hyphens. The name “owner” is reserved.")
            spelling = spelling_read(data, agent)       # owner feature agent_spelling
            # the AI providers build: an account with a key or a model server's address, whose program the agent runs
            account = data.get("account")
            if account is not None and not (isinstance(account, str) and ENTRY_ID.fullmatch(account)):
                raise ValueError("account must be the ID of an account")
            held = lifecycle.model_account(team_read(), {"account": account}) if account is not None else None
            if account is not None:
                # an account that Founderizer no longer has: add_server_agent says it, with its code (D7), as a
                # refusal of the route's read part gives its words alone
                if held and held["runtime"] and runtime not in (None, held["runtime"]):
                    raise ValueError(ACCOUNT_WORDS["account_runtime"].format(
                        aid=account, label=runtime_label(held["runtime"])))
                runtime = held["runtime"] if held else None
            elif runtime not in SWITCH_RUNTIMES:
                raise ValueError("Choose ChatGPT or Claude.")
            if role not in ("worker", "lead"):
                raise ValueError("Choose Worker or Lead.")
            if parent is not None and not (isinstance(parent, str) and AGENT_NAME.match(parent)):
                raise ValueError("reports_to must be the manager, a lead or null")
            return dict({"server": server, "base_sha256": base, "agent": agent, "runtime": runtime, "role": role,
                         "reports_to": parent}, **({"account": account} if account is not None else {}),
                        **({"spelling": spelling} if spelling is not None else {}))
        return self.ui_command(f"servers/{server}/agents", read, lambda body: add_server_agent(server, body), kit=True)

    def ui_server_prepare(self, server):
        """POST /ui/servers/<server>/prepare: the other runtime of an agent on this server, before its switch."""
        def read(data):
            agent, runtime = data.get("agent"), data.get("runtime")
            if not (isinstance(agent, str) and AGENT_NAME.match(agent)) or agent in RESERVED_AGENT_NAMES:
                raise ValueError("Choose an agent on this server.")
            if runtime not in SWITCH_RUNTIMES:
                raise ValueError("Choose ChatGPT or Claude.")
            return {"server": server, "agent": agent, "runtime": runtime}
        return self.ui_command(f"servers/{server}/prepare", read, lambda body: prepare_server_agent(server, body))

    def ui_servers_shape(self):
        """POST /ui/servers/shape (owner features fleet_shape and hub_shared_later): the step of the slider that the
        owner chose for a fleet that runs. `pressed`: the owner's own press in the app (owner_press), which the step one
        of a hub that takes no agents needs (set_shape)."""
        pressed = self.owner_press()

        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "base_sha256", "step"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            base, step = data.get("base_sha256"), data.get("step")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            if step not in SHAPE_STEPS:
                raise ValueError("Choose 1 server, 2 servers, or a server for each agent.")
            return {"base_sha256": base, "step": step, "pressed": pressed}
        return self.ui_command("servers/shape", read, set_shape, kit=True)

    def ui_servers_made(self):
        """POST /ui/servers/made (feature server_made, F17's SP1): one record of a server that a client made, as its
        key signed it. The form and the signature are checked here, before LOCK (server_made_statement)."""
        return self.ui_command("servers/made", server_made_statement, server_made_add)

    def ui_servers_made_read(self, query):
        """GET /ui/servers/made (feature server_made): the records, the fleet's id and the clients' marks. Not scrubbed:
        each value is of a fixed form that its write checked, and a signature must reach its reader as it was made."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            view = server_made_view()
        return self.json(200, dict(db=generation, **view), {"Cache-Control": "no-store"})

    def ui_servers_made_swept(self):
        """POST /ui/servers/made/swept {by} (feature server_made): the client whose key has this `by` moved its files'
        records, so it reads them no more."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "by"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            by = data.get("by")
            if not (isinstance(by, str) and SIGNER_BY.fullmatch(by)):
                raise ValueError("by must be the SHA-256 of a client's key")
            return {"by": by}
        return self.ui_command("servers/made/swept", read, server_made_swept)

    def ui_server_install_ended(self, server):
        """POST /ui/servers/<server>/install-ended {address} (feature server_made): the end of a client's install of
        this server, at its address in team.json (install_ended_keep)."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "address"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            address = data.get("address")
            if not (isinstance(address, str) and 0 < len(address) <= 253):
                raise ValueError("Enter the server’s address.")
            return {"address": address}
        return self.ui_command(f"servers/{server}/install-ended", read, lambda body: install_ended_keep(server, body))

    def ui_servers_grant(self):
        """POST /ui/servers/grant (owner feature server_access): Read or Fix on one server for one agent, or null."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "agent", "server", "level"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            agent, server, level = data.get("agent"), data.get("server"), data.get("level")
            if not (isinstance(agent, str) and AGENT_NAME.fullmatch(agent)):
                raise ValueError("Enter an agent’s name.")
            if not (isinstance(server, str) and SERVER_HOST.fullmatch(server)):
                raise ValueError("Enter the server name shown on your private network.")
            if level is not None and level not in SERVER_LEVELS:
                raise ValueError("Choose View only, Fix or No access.")
            return {"agent": agent, "server": server, "level": level}
        return self.ui_command("servers/grant", read, grant_server, kit=True)

    def door_route(self, act):
        """A route of the door's own (DevOps plan C4): answered only to the door's address, which act() checks."""
        try:
            return self.json(200, act())
        except Refusal as e:
            return self.json(e.status, refusal_body(e))

    def ui_server_remove(self, server):
        """POST /ui/servers/<server>/remove: a server with no agent leaves Fleet."""
        def read(data):
            base = data.get("base_sha256")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            return {"server": server, "base_sha256": base}
        return self.ui_command(f"servers/{server}/remove", read, lambda body: remove_server(server, body), kit=True)

    def ui_server_key_swap(self, server):
        """POST /ui/servers/<server>/key-swap: the owner's wish for this server's key swap (server_key_swap)."""
        def read(data):
            base = data.get("base_sha256")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            return {"server": server, "base_sha256": base, "wish": key_swap_wish_body(data)}
        return self.ui_command(f"servers/{server}/key-swap", read, lambda body: server_key_swap(server, body), kit=True)

    def ui_server_key_swap_reading(self, server):
        """POST /ui/servers/<server>/key-swap-reading: what the owner's Mac app read as root of this server's vault
        (server_key_swap_reading)."""
        def read(data):
            base, swaps, reason = data.get("base_sha256"), data.get("swaps"), data.get("reason")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            if not isinstance(swaps, bool):
                raise ValueError("swaps must be true or false: what the vault's own step read")
            if reason is not None and not (isinstance(reason, str) and reason.strip() and
                                           len(reason) <= KEY_SWAP_REASON and "\n" not in reason):
                raise ValueError(f"Enter a reason of up to {KEY_SWAP_REASON} characters on one line, or leave the "
                                 "field blank.")
            return {"server": server, "base_sha256": base, "swaps": swaps,
                    "reason": " ".join(reason.split()) if reason else None}
        return self.ui_command(f"servers/{server}/key-swap-reading", read,
                               lambda body: server_key_swap_reading(server, body), kit=True)

    def ui_hosts(self, query):
        """GET /ui/hosts (owner feature hosts): where each agent's connections went, on each server with the outgoing
        gate, as the gate recorded them (hosts_view). ?agent=<name> gives that agent's rows with their full names."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        agent = query.get("agent")
        if agent is not None and not AGENT_NAME.match(str(agent)):
            return self.json(400, {"error": "Enter an agent’s name."})
        return self.json(200, scrub(hosts_view(agent)), {"Cache-Control": "no-store"})     # q takes the lock

    def ui_homes(self, query):
        """GET /ui/homes (owner feature homes): what stays in each agent's home, as its server's service read it
        (homes_view). ?agent=<name> gives that agent's rows, up to HOME_ONE_AGENT."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        agent = query.get("agent")
        if agent is not None and not AGENT_NAME.match(str(agent)):
            return self.json(400, {"error": "Enter an agent’s name."})
        return self.json(200, scrub(homes_view(agent)), {"Cache-Control": "no-store"})     # q takes the lock

    def ui_goal(self, goal_id, query):
        """One goal with its recorded spending and history (owner API 1.3). The Release A parameters of GOAL_READ
        (SPEC-V34 3.A4.4) take goal_read; without them and without clean_hidden=1 the answer is that of before."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        if owner_read_new(query, GOAL_READ):
            try:
                result = goal_read(goal_id, query, generation)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
            if result is None:
                return self.json(404, {"error": "no such goal"})
            return self.json(200, result, {"Cache-Control": "no-store"})
        with LOCK:
            g = goal_row(goal_id)
            if not g:
                return self.json(404, {"error": "no such goal"})
            spends = [{"id": r["id"], "amount": r["cents"] / 100, "currency": r["currency"], "what": r["what"],
                       "task": r["task"], "by": r["by"], "created": r["created"]}
                      for r in q("SELECT * FROM spends WHERE goal=? ORDER BY id", (goal_id,))]
            history = [dict(r) for r in q("SELECT id, ts, by, kind, detail FROM goal_history WHERE goal=? ORDER BY id",
                                          (goal_id,))]
            result = dict(db=generation, goal=goal_view(g), spends=spends, history=history)
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_goal_state(self, goal_id):
        def read(data):
            action, note = data.get("action"), data.get("note", "")
            if action not in GOAL_ACTIONS:
                raise ValueError("Choose Pause, Resume, Mark as done, Drop or Reopen.")
            if not isinstance(note, str) or len(note) > 2000:
                raise ValueError("Keep the note to 2,000 characters or fewer.")
            return {"goal": goal_id, "base_revision": base_revision(data), "action": action, "note": note.strip()}

        def act(body):
            g = goal_row(goal_id)
            if not g:
                raise Refusal(404, "no such goal")
            if body["base_revision"] != g["revision"]:
                raise Conflict("The goal has changed. Reload it to see the latest version.", revision=g["revision"])
            if g["state"] not in GOAL_ACTIONS[body["action"]][0]:
                raise Refusal(409, f"{gref(goal_id)} is {g['state']}. The following doesn't apply: {body['action']}.")
            extra = goal_state_change(g, body["action"], body["note"])
            return dict(extra, goal=goal_view(goal_row(goal_id)))
        return self.ui_command(f"goals/{goal_id}/state", read, act, receipt=GOAL_RECEIPT)

    def ui_triggers(self, query):
        """Every trigger that is not deleted, with the fleet limit (owner API 1.7). The Release A parameters of
        TRIGGERS_READ (SPEC-V34 3.A4.4) take triggers_read; without them and without clean_hidden=1 the answer is that
        of before."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        if owner_read_new(query, TRIGGERS_READ):
            try:
                result = triggers_read(query, generation)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
            return self.json(200, result, {"Cache-Control": "no-store"})
        with LOCK:
            t0 = now()
            rows = q("SELECT * FROM triggers WHERE state<>'deleted' ORDER BY id")
            result = {"db": generation,
                      "triggers": [owner_trigger_view(t, t0) for t in rows]}
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_trigger(self, trigger_id, query):
        """One trigger with its next five due times and its runs, newest first. The Release A parameters of
        TRIGGER_NEW, or clean_hidden=1, take trigger_detail_read or, with run_id, trigger_reason_slice (SPEC-V34
        3.A4.4); without them the answer is that of before, byte for byte."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        if owner_read_new(query, TRIGGER_NEW):
            try:
                if trigger_id > OWNER_READ_MAX:
                    raise Refusal(400, f"a trigger id is a whole number from 1 to {OWNER_READ_MAX}")
                p = trigger_read_params(query)
                read = trigger_reason_slice if "run_id" in p else trigger_detail_read
                result = read(trigger_id, query, generation, p)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
            if result is None:
                return self.json(404, {"error": "no such trigger"})
            return self.json(200, result, {"Cache-Control": "no-store"})
        try:
            before, limit = int(query.get("before") or 0), int(query.get("limit") or 50)
            if not 0 <= before < 2 ** 53 or not 1 <= limit <= 200:
                raise ValueError()
        except ValueError:
            return self.json(400, {"error": "Choose a previous run and enter a limit of 1 to 200 results."})
        with LOCK:
            t = trigger_row(trigger_id)
            if not t:
                return self.json(404, {"error": "no such trigger"})
            rows = q("SELECT * FROM trigger_runs WHERE trigger_id=? AND (?=0 OR id<?) ORDER BY id DESC LIMIT ?",
                     (trigger_id, before, before, limit + 1))
            spec = json.loads(t["check_spec"]) if t["check_spec"] else {}
            code = q1("SELECT source FROM trigger_code WHERE sha256=?", (spec.get("sha256"),)) \
                if spec.get("code") == "saved" else None
            result = {"db": generation, "trigger": owner_trigger_view(t, now()), "upcoming": trigger_upcoming(t),
                      "runs": [run_view(r) for r in rows[:limit]],
                      "next": rows[limit - 1]["id"] if len(rows) > limit else None,
                      "history": [dict(h, detail=json.loads(h["detail"])) for h in q(
                          "SELECT revision, ts, by, action, detail FROM trigger_history WHERE trigger_id=? ORDER BY id DESC "
                          "LIMIT 50", (trigger_id,))],
                      "source": code["source"] if code else None}
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_checks(self, query):
        """The check files that the owner can pin (owner API 1.8), within the app's 2 MiB answer limit."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        rev, checks, skipped = check_catalog()
        if not rev:
            return self.json(503, {"error": "Founderizer doesn’t have a saved project version yet."})
        result = {"db": generation, "revision": rev, "checks": checks, "skipped": skipped}
        if len(json.dumps(result)) > CATALOG_MAX:
            return self.json(413, {"error": "The checks exceed the 2 MiB limit. Remove or shorten some files in the checks folder."})
        return self.json(200, result, {"Cache-Control": "no-store"})

    def ui_trigger_state(self, trigger_id):
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "base_revision", "action"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            if not isinstance(data.get("action"), str) or data["action"] not in TRIGGER_ACTIONS:
                raise ValueError("action must be pause, resume, delete, run_now or check_now")
            return {"trigger": trigger_id, "base_revision": base_revision(data), "action": data["action"]}

        return self.ui_command(f"triggers/{trigger_id}/state", read, lambda body: trigger_state_act(trigger_id, body),
                               receipt=TRIGGER_RECEIPT)

    def ui_health(self, query):
        """Hub, database, backup and machine health in one answer (owner API 1.5)."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            result = dict(health_view(), db=generation, changes=change_counts())
        result["config_ref"] = config_keyed_reading(now())      # step (c), outside LOCK: it may read a file and git
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_diagnostics(self, query):
        """GET /ui/diagnostics?db= (owner feature diagnostics, UI-API.md 1.167): the hub's own faults and refused
        calls of the code that runs now, as diagnostics.view gives them: classes, files and lines, numbers and times,
        and no words. Report a problem shows each line that it makes of them before it sends anything. Its stalls
        (UI-API.md 1.284) no app reads yet."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            with LOCK:
                rows = fault_rows()
        except sqlite3.Error:       # a database that refused the table at the start: nothing to say
            rows = []
        answer = diagnostics.view(rows, tools={tool[1] for tool in TOOLS})
        if secret_hit(json.dumps(answer)):      # the types leave no room for one; this gate is the last word
            answer = {"faults": [], "refusals": [], "stalls": []}
        return self.json(200, dict(answer, db=generation), {"Cache-Control": "no-store"})

    def ui_error_reports(self, query):
        """GET /ui/error-reports?db= (owner feature error_reports, the owner's yes of 16 November 2026): {"send": true}
        while the owner has turned error reports on, else false. Bound to the generation, as every owner read."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            on = error_reports_on()
        return self.json(200, {"send": on, "db": generation}, {"Cache-Control": "no-store"})

    def ui_error_reports_set(self):
        """POST /ui/error-reports {"send": true|false}: the owner's switch of error reports (Settings › Help › Help
        improve Founderizer, or the first page of the setup). Only the owner's app sends it (owner_mcp.NOT_TOOLS);
        the day's report goes at the tick's next pass when it is due."""
        def read(data):
            if not isinstance(data.get("send"), bool):
                raise ValueError("Choose whether to send it.")
            return {"send": data["send"]}

        return self.ui_command("error-reports", read, lambda body: set_error_reports(body["send"]))

    def ui_wait(self, query):
        """GET /ui/wait?db=&since=&wait= (owner feature live_changes): answers when something the owner sees changed
        since `since`, the token of /ui/state or of an earlier wait, or after `wait` seconds (at most WAIT_MAX) with
        the token unchanged. Only its boot and its `state` part count, so a hub that restarted answers at once.
        Nothing is held while it waits: not LOCK, and no row is written."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            wait = max(0.0, min(float(query.get("wait") or WAIT_MAX), WAIT_MAX))
        except ValueError:
            return self.json(400, {"db": generation, "error": "Enter the wait time in seconds."})
        boot, _, rest = str(query.get("since") or "").partition(".")
        state = rest.partition(".")[0]
        with CHANGES:
            CHANGE_WAITS[0] += 1
            try:
                news = CHANGES.wait_for(lambda: boot != CHANGE["boot"] or state != str(CHANGE["state"])
                                        or STOPPING.is_set(), timeout=wait)     # a stop answers now (stop_serving)
            finally:
                CHANGE_WAITS[0] -= 1
        if news and wait:
            time.sleep(WAIT_GATHER)
        return self.json(200, {"db": generation, "token": change_token()}, {"Cache-Control": "no-store"})

    def ui_pages_gate(self, query=None):
        """Common access + key + dormancy + app + generation check for /ui/pages/ routes (step C7, H6/H16). The app is
        the one that calls, by its own word (pages_for): a phone or a PC whose app never said "pages" gets no artifact,
        also while the owner's computer draws them."""
        if not self.ui_allowed():
            return None
        held = owner_key()
        if not held or not held.get("sha256"):
            self.json(409, {"error": "Founderizer has no saved key for the owner's computer."})
            return None
        if not pages_for(self.draws_app()):
            self.json(409, {"error": PAGES_APP_WORDS if pages_open() else PAGES_CLOSED_WORDS})
            return None
        # the owner's AI tools open no artifact (S25): their reads can come with no label (draws_heard). ui_page_sent
        # refuses their writes, and those of each other program, with words of its own
        label, session = ((self.headers.get(h) or "").strip() for h in ("X-Fleet-Client", "X-Fleet-Session"))
        if query is not None and (request_hand(label, self.ui_device, session=session) == "tool" or not label and
                                  self.headers.get("User-Agent", "").startswith(OWNER_TOOL_AGENTS)):
            self.json(403, {"error": PAGE_TOOL_HELD})
            return None
        generation = kv_get("db_id")
        if query is not None and query.get("db") != generation:
            self.json(409, refusal_words.answer("hub_changed"))
            return None
        return generation

    def ui_pages_again(self):
        """The gate's two questions about the app once more, for a request that waited for LOCK or for a change, right
        before it writes or answers: None, or the refusal as (status, body), which its caller sends with LOCK free,
        because a slow client can hold the socket for seconds. The key that the request came with must still be the one
        of its app (stream_authorized), because a phone that the owner removed, or a new one under the same name, can
        come while an older request waits; and that app must still say "pages" (pages_for)."""
        if not self.stream_authorized():
            return 403, refusal_words.answer("not_owner_device", address=self.client_address[0] if not getattr(
                self, "cloud_socket", False) else "cloud-unix")
        if not pages_for(self.draws_app()):
            return 409, {"error": PAGES_APP_WORDS if pages_open() else PAGES_CLOSED_WORDS}
        return None

    def ui_page_opens(self, row):
        """True when this hub holds the newest version of artifact `row` whole, else the 410 as its answer: it stays
        closed on each route that gives something of it (page_closed)."""
        words = page_closed(row)
        if words:
            self.json(410, {"error": words})
        return not words

    def ui_pages_list(self, query):
        """GET /ui/pages?db=<gen>[&agent=<name>][&limit=<n>][&cursor=<c>] (feature pages): the artifacts that the store
        holds, of all agents or of one, newest updated first. One that the sweep removed is not among them: its row
        stays only for the title of the messages that link it. Nor is one that this hub refuses (pages_shown): the
        answer goes on behind it, and looks at PAGES_LIST_LOOKED for that at most. One answer has at most `limit` of
        them (PAGES_LIST_MOST) and PAGES_LIST_BYTES. When that cuts the list, `next` is the cursor of the rest, so no
        app reads an artifact that is not there as one that went. The last answer to a cursor says `next`: null.

        A write between two parts moves its artifact to the start, over the parts that the app has already, so the rest
        would not hold it and `next`: null would say that the app has all. So a cursor is of one generation of the list
        (pages_list_gen), read before its rows, and after each look at the rows it must still be the one: else 409
        with the code cursor_stale, and the app reads the list from its start. A first part, which has given nothing
        yet, reads its rows again instead: else its own `next` would be of a list that is gone already."""
        generation = self.ui_pages_gate(query)
        if generation is None:
            return
        agent, limit = query.get("agent"), query.get("limit") or str(PAGES_LIST_MOST)
        if agent and not AGENT_NAME.fullmatch(agent):
            return self.json(400, {"error": "Enter a valid agent name."})
        if not (re.fullmatch(r"[1-9][0-9]{0,2}", limit) and int(limit) <= PAGES_LIST_MOST):
            return self.json(400, {"error": f"Enter a whole number from 1 to {PAGES_LIST_MOST} for the limit."})
        after, limit = PAGES_CURSOR.fullmatch(query["cursor"]) if query.get("cursor") else None, int(limit)
        if query.get("cursor") and not after:
            return self.json(400, {"error": "Use the next value of an earlier answer for the cursor."})
        # with no cursor from the end of time on: the same statement, a range of the index in each case
        at = (float(after.group(1)), int(after.group(2))) if after else (1e300, 0)
        gen = int(after.group(3)) if after else pages_list_gen()
        whose, who = ("keeper=? AND ", (agent,)) if agent else ("", ())
        pages, size, looked, more, full, again = [], 0, 0, True, False, PAGES_LIST_AGAIN
        while more and not full and len(pages) < limit and looked < PAGES_LIST_LOOKED:
            step = PAGES_LIST_MOST if looked else limit     # more than the limit only behind artifacts that are refused
            rows = db_read(f"SELECT * FROM pages WHERE {whose}removed IS NULL AND (updated, id) < (?, ?) "
                           "ORDER BY updated DESC, id DESC LIMIT ?", (*who, *at, step + 1))
            if (after or looked or again) and pages_list_gen() != gen:  # the rows that it gives are of one generation
                if after:
                    return self.json(409, {"error": "The list of artifacts changed. Read it again from its start.",
                                           "code": "cursor_stale"})
                if looked:
                    break               # what was read before the change, and a `next` that says so
                gen, again = pages_list_gen(), again - 1
                continue
            more, rows = len(rows) > step, rows[:step]
            shown, looked = {r["id"] for r in pages_shown(rows)}, looked + len(rows)
            for r in rows:
                if r["id"] in shown:
                    page = scrub(page_summary(r))
                    size += len(json.dumps(page).encode()) + 2      # as json() sends it, with what is between two
                    full = len(pages) == limit or bool(pages) and size > PAGES_LIST_BYTES
                    if full:
                        break
                    pages.append(page)
                at = (r["updated"], r["id"])        # the cursor goes past a refused one too, so it never stops there
        answer = {"db": generation, "pages": pages}
        if more or full:
            answer["next"] = f"{at[0]!r}-{at[1]}-{gen}"
        elif after:
            answer["next"] = None
        return self.json(200, answer, {"Cache-Control": "no-store"})

    def ui_page_get(self, ref, query):
        """GET /ui/pages/PG-<id>?db=<gen>[&version=<n>] (feature pages): metadata, version info, lists schema, and file
        manifest including MIME/extension type, SHA-256, and inline script hashes (H12)."""
        generation = self.ui_pages_gate(query)
        if generation is None:
            return
        pid = int(PAGE_REF.fullmatch(ref).group(1))
        token = page_rev_current(pid)       # before the rows: a write between moves the token, and the app reads again
        row = db_read_one("SELECT * FROM pages WHERE id=?", (pid,))
        if not row or not page_shown(row):
            return self.json(404, {"error": f"Couldn’t find item PG-{pid}."})
        ver_raw = query.get("version")
        if ver_raw not in (None, ""):
            if not (ver_raw.isascii() and ver_raw.isdigit() and int(ver_raw) >= 1):
                return self.json(400, {"error": "Enter a whole number greater than zero for the version."})
            ver = int(ver_raw)
        else:
            ver = row["current_version"]
        if not self.ui_page_opens(row):
            return
        ver_row = page_version_row(pid, ver) if ver else None
        file_rows = page_version_files(row, ver_row) if ver_row else []
        if ver and (not ver_row or file_rows is None):      # also an older one that the app asks for, or one that went
            return self.json(404, {"error": f"PG-{pid} doesn't have version {ver}."})
        file_rows = [f for f in file_rows if not page_path_reserved(f["path"])]
        hashes = []
        if ver_row and ver_row["script_hashes"] is not None:    # made at its write, from the bytes that the hub serves
            hashes = json.loads(ver_row["script_hashes"])
        elif ver_row:       # NULL: a version of before them, with scripts perhaps: made now, under the same bound
            read = {f["path"]: page_bytes(f["sha256"], f["size"]) for f in file_rows if f["path"].endswith(".html")}
            try:
                hashes = page_version_scripts({path: data for path, data in read.items() if data is not None})
            except Refusal as e:
                return self.json(409, scrub({"error": f"{page_called(row)} cannot open: {e}"}))
        files_out = []
        for f in file_rows:
            ext = f["path"].rsplit(".", 1)[1] if "." in f["path"] else ""
            files_out.append({
                "path": f["path"],
                "type": ext,
                "mime": PAGE_MIMES.get(ext, "application/octet-stream"),
                "size": f["size"],
                "sha256": f["sha256"],
                "script_hashes": hashes if ext == "html" else [],
            })
        if ver_row:         # exactly the kit that it was written with; none when the hub does not hold that one
            files_out.extend(page_kit_entries(page_version_kit(ver_row["kit_sha256"], row["layout_locked"] != 0) or {}))
        lists_rows = db_read("SELECT name, kind, value_type, spec, revision FROM page_lists WHERE page=? "
                             "ORDER BY name", (pid,))
        lists_out = [{"name": l["name"], "kind": l["kind"], "type": l["value_type"],
                      "spec": json.loads(l["spec"] or "{}"), "revision": l["revision"]} for l in lists_rows]
        revision = sum(l["revision"] for l in lists_rows)
        version_info = ({"version": ver_row["version"], "total_bytes": ver_row["total_bytes"],
                         "own_bytes": ver_row["own_bytes"], "own_files": ver_row["own_files"],
                         "made_by": ver_row["made_by"], "created": ver_row["created"]} if ver_row else None)
        body = dict(page_summary(row), db=generation, version=version_info, files=files_out,
                    script_hashes=hashes, lists=lists_out, revision=revision, token=token)
        return self.json(200, scrub(body), {"Cache-Control": "no-store"})

    def ui_page_file(self, ref, rel, query):
        """GET /ui/pages/PG-<id>/files/<path>?db=<gen>[&version=<n>] (feature pages, H12): serve raw artifact file bytes
        from page_bytes() with strict sandbox headers; never serves a path absent from the version's page_files, nor a
        file of any other version (page_version_files)."""
        generation = self.ui_pages_gate(query)
        if generation is None:
            return
        if not page_path_valid(rel):
            return self.json(404, {"error": "Couldn’t find this file in the selected item."})
        pid = int(PAGE_REF.fullmatch(ref).group(1))
        row = db_read_one("SELECT * FROM pages WHERE id=?", (pid,))
        if not row or not page_shown(row):
            return self.json(404, {"error": f"Couldn’t find item PG-{pid}."})
        ver_raw = query.get("version")
        if ver_raw not in (None, ""):
            if not (ver_raw.isascii() and ver_raw.isdigit() and int(ver_raw) >= 1):
                return self.json(400, {"error": "Enter a whole number greater than zero for the version."})
            ver = int(ver_raw)
        else:
            ver = row["current_version"]
        if not self.ui_page_opens(row):
            return
        ver_row = page_version_row(pid, ver) if ver else None
        file_rows = page_version_files(row, ver_row) if ver_row else []
        if ver and (not ver_row or file_rows is None):      # also an older one that the app asks for, or one that went
            return self.json(404, {"error": f"PG-{pid} doesn't have version {ver}."})
        if page_path_reserved(rel):     # the kit's, whatever a row of page_files says
            if not ver_row:
                return self.json(404, {"error": f"File {rel} is missing from PG-{pid}."})
            named = ver_row["kit_sha256"], row["layout_locked"] != 0
            kit = page_version_kit(*named)
            if kit is None:
                return self.json(410, {"error": page_kit_missing(*named)})
            if rel not in kit:
                return self.json(404, {"error": f"File {rel} is missing from PG-{pid}."})
            data = kit[rel]
            sha, leaf = hashlib.sha256(data).hexdigest(), rel.rsplit("/", 1)[-1]
            return self.send(200, data, "application/octet-stream", {
                "Content-Disposition": f'attachment; filename="{leaf}"',
                "Content-Security-Policy": "sandbox",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "X-Fleet-SHA256": sha,
            })
        # kit/ is the hub's own: a file that an artifact's version has there is never served
        frow = None if page_path_reserved(rel) else next((f for f in file_rows if f["path"] == rel), None)
        if not frow:
            return self.json(404, {"error": f"File {rel} is missing from PG-{pid}."})
        data = page_bytes(frow["sha256"], frow["size"])
        if data is None:
            return self.json(410, {"error": "This output file is no longer available in Founderizer."})
        leaf = rel.rsplit("/", 1)[-1]
        return self.send(200, data, "application/octet-stream", {
            "Content-Disposition": f'attachment; filename="{leaf}"',
            "Content-Security-Policy": "sandbox",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "X-Fleet-SHA256": frow["sha256"],
        })

    def ui_page_rows_get(self, ref, query):
        """GET /ui/pages/PG-<id>/rows?db=<gen>[&list=<name>] (feature pages): current rows, list revisions, and overall
        artifact revision."""
        generation = self.ui_pages_gate(query)
        if generation is None:
            return
        pid = int(PAGE_REF.fullmatch(ref).group(1))
        token = page_rev_current(pid)       # before the rows: a write between moves the token, and the app reads again
        row = db_read_one("SELECT * FROM pages WHERE id=?", (pid,))
        if not row or not page_shown(row):
            return self.json(404, {"error": f"Couldn’t find item PG-{pid}."})
        if not self.ui_page_opens(row):
            return
        all_lists = db_read("SELECT name, kind, value_type, spec, revision FROM page_lists WHERE page=? ORDER BY name",
                            (pid,))
        lname = query.get("list")
        if lname not in (None, ""):
            if not PAGE_LIST_NAME.fullmatch(lname):
                return self.json(400, {"error": "Enter a valid list name."})
            selected = [l for l in all_lists if l["name"] == lname]
            if not selected:
                return self.json(404, {"error": f"PG-{pid} doesn't contain the list {lname}."})
            raw_rows = db_read("SELECT * FROM page_rows WHERE page=? AND list=? ORDER BY key", (pid, lname))
        else:
            selected = all_lists
            raw_rows = db_read("SELECT * FROM page_rows WHERE page=? ORDER BY list, key", (pid,))
        by_list = {l["name"]: [] for l in selected}
        held = {name: [] for name in by_list}
        for r in raw_rows:
            if r["list"] in held:
                held[r["list"]].append(r)
        seen = {}
        for r in (r for l in selected for r in page_rows_fit(pid, l, held[l["name"]], seen)):
            try:
                val = json.loads(r["value"])
            except ValueError:
                val = r["value"]
            by_list[r["list"]].append({
                "key": r["key"],
                "value": val,
                "by": r["by"],
                "made_by": r["made_by"],
                "hand": r["hand"] if r["channel"] == PAGE_NATIVE else None,     # an old row of a page has one too
                "channel": r["channel"],
                "updated": r["updated"],
                "revision": r["revision"],
                "struck": bool(r["struck"]),
            })
        revisions = {l["name"]: l["revision"] for l in all_lists}
        revision = sum(l["revision"] for l in all_lists)
        return self.json(200, scrub({
            "db": generation,
            "page": f"PG-{pid}",
            "revision": revision,
            "token": token,
            "revisions": revisions,
            "lists": by_list,
        }), {"Cache-Control": "no-store"})

    def ui_page_sent(self, fields):
        """The JSON body of a POST under /ui/pages/PG-<id>/ from Founderizer's own app or an enrolled device (every
        other hand: 403), with no field but `fields`, for the fleet's records of now. With "list" among the fields it
        names one write: its list, its op (put without one) and the value of a put or an add. None once a refusal went
        out."""
        generation = self.ui_pages_gate()
        if generation is None:
            return None
        session = (self.headers.get("X-Fleet-Session") or "").strip() or None
        hand = request_hand(self.headers.get("X-Fleet-Client", "").strip(), self.ui_device, None, None, session)
        if hand not in ("app", "device"):
            return self.json(403, {"error": "You can edit these entries only in Founderizer on the owner’s computer or "
                                            "a registered device. AI agents and other programs can’t edit them."})
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self.json(415, {"error": "application/json required"})
        if len(self.body()) > PAGE_ROW_BODY_MAX:
            return self.json(413, {"error": "There’s too much to send at once. Try sending less at a time."})
        try:
            data = json.loads(self.body().decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self.json(400, {"error": "Founderizer couldn’t read the information you sent. Try again."})
        if not isinstance(data, dict):
            return self.json(400, {"error": "JSON object required"})
        extra = sorted(set(data) - fields)
        if extra:
            return self.json(400, {"error": f"unknown field {extra[0]}"})
        if data.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        if "list" not in fields:
            return data
        lname = data.get("list")
        if not isinstance(lname, str) or not PAGE_LIST_NAME.fullmatch(lname):
            return self.json(400, {"error": "Choose a list that belongs to this item."})
        op = str(data.get("op") or "put").strip().lower()
        if op not in ("put", "add", "remove", "strike"):
            return self.json(400, {"error": "Choose Replace, Add, Remove or Cross out."})
        if op in ("put", "add") and "value" not in data:
            return self.json(400, {"error": f"Enter a value for “{op}”."})
        return dict(data, op=op)

    def ui_page_under_lock(self, pid, generation, act):
        """`act(the row of artifact pid)` under LOCK, for a live artifact that this hub shows and holds whole, in the
        fleet's records `generation`: its answer, or None once a refusal went out. When a version came or a file went
        while the request waited for LOCK, it looks once more, PAGE_LOOKS times in all: a version that nobody looked at
        is never taken for one that opens."""
        for _look in range(PAGE_LOOKS):
            # with LOCK free alone: a signature is checked, and the artifact's files are read (page_look)
            row = db_read_one("SELECT * FROM pages WHERE id=?", (pid,))
            look = page_look(row) if row and page_shown(row) else None
            with LOCK:
                refused, done = self.ui_page_act(pid, generation, look, act)
            if refused:
                return self.json(*refused)
            if done is not None:
                return done
        # it changed at each look: nothing was done, and the app asks again
        return self.json(503, refusal_words.answer("hub_busy"), {"Retry-After": "1", "Cache-Control": "no-store"})

    def ui_page_act(self, pid, generation, look, act):
        """Under LOCK, for ui_page_under_lock: (the refusal as (status, body), which it sends with LOCK free, or None;
        the answer of `act`). Both are None when the artifact is not the one that `look` (page_look) saw."""
        if kv_get("db_id") != generation:
            return (409, refusal_words.answer("hub_changed")), None
        refused = self.ui_pages_again()         # it waited for LOCK: the key and the word of its app are asked again
        if refused:
            return refused, None
        page_row = read_row("SELECT * FROM pages WHERE id=?", (pid,))
        if not page_row or not page_shown(page_row):
            return (404, {"error": "Couldn’t find this item."}), None
        if page_row["ended"] is not None:      # before its lists: a removed artifact has none (reader A N2)
            return (409, scrub({"error": page_ended_words(page_row)})), None
        if not page_look_holds(look, page_row):
            return None, None
        if look.words:
            return (410, {"error": look.words}), None
        try:
            return None, act(page_row)
        except (ToolError, Refusal) as e:       # its status comes with it (PageRefused), never from its words, which
            return (getattr(e, "status", 400), scrub(refusal_body(e))), None        # hold the title; or 400

    def ui_page_rows_post(self, ref):
        """POST /ui/pages/PG-<id>/rows (feature pages, design 5.2, H14): write/update/remove/strike one row for the
        code of the page that is open in the owner's app, from an app or enrolled device ONLY (hand in ('app',
        'device')); every other hand is refused with 403. The page chose the list, the key and the value, so the row is
        stored with the channel "page" and no hand, whatever the request says of itself. Enforces 120 writes/min per
        artifact per app, runs inside area('quiet'), and notifies PAGE_CHANGES."""
        data = self.ui_page_sent({"db", "list", "op", "key", "value", "revision"})
        if data is None:
            return
        lname, op, pid = data["list"], data["op"], int(PAGE_REF.fullmatch(ref).group(1))
        app_id = DRAWS_COMPUTER if self.ui_device is None else device_app(self.ui_device)
        if not page_write_rate_ok(pid, app_id):         # words that reach the owner's app: no code of the artifact
            return self.json(429, {"error": f"This app has reached the limit of {PAGE_WRITE_RATE_LIMIT} changes per "
                                            "minute for this item."}, {"Retry-After": "1", "Cache-Control": "no-store"})

        def write(page_row):
            list_row = read_row("SELECT * FROM page_lists WHERE page=? AND name=?", (pid, lname))
            if not list_row:
                raise PageRefused(404, f"{page_called(page_row)} doesn't have a list named {lname}.")
            key, new_rev, token = page_write_row(
                page_row, list_row, op, data.get("key"), data.get("value"), "owner", None, None,
                revision=data.get("revision"), agent=None, channel="page")
            total_rev = read_row("SELECT COALESCE(SUM(revision), 0) r FROM page_lists WHERE page=?", (pid,))["r"]
            return key, new_rev, token, total_rev
        written = self.ui_page_under_lock(pid, data["db"], write)
        if written is None:
            return
        key, new_rev, token, total_rev = written
        return self.json(200, scrub({
            "ok": True,
            "db": data["db"],
            "page": f"PG-{pid}",
            "list": lname,
            "key": key,
            "op": op,
            "list_revision": new_rev,
            "revision": total_rev,
            "token": token,         # this write's own: a token read after LOCK can be of a later write (HC-6)
        }), {"Cache-Control": "no-store"})

    def ui_page_control(self, ref):
        """POST /ui/pages/PG-<id>/controls (feature pages): Founderizer's app is about to draw a control of its own for
        one write of a row, which it says whole: {db, place, list, op, key, value}. The answer gives what the press will
        do, as the app must show it (`press`), the hash of exactly that (`shown`), and the control's id, which works
        once (page_control_open). The app gives neither the id nor the hash to the code of the page."""
        data = self.ui_page_sent({"db", "place", "list", "op", "key", "value"})
        if data is None:
            return
        place, pid = data.get("place"), int(PAGE_REF.fullmatch(ref).group(1))
        if not isinstance(place, str) or not PAGE_CONTROL_PLACE.fullmatch(place):
            return self.json(400, {"error": "place names the control: 1 to 64 of a-z, 0-9, '.', '_' and '-'"})
        app_id = DRAWS_COMPUTER if self.ui_device is None else device_app(self.ui_device)
        with LOCK:              # before each refusal below: the button of before must not stay for what is new there
            page_control_end(pid, app_id, place)
        # its own count, so the writes of the page's code (ui_page_rows_post) leave the owner's own presses theirs
        if not page_write_rate_ok(pid, (app_id, PAGE_NATIVE)):
            return self.json(429, {"error": f"This app has reached the limit of {PAGE_WRITE_RATE_LIMIT} changes per "
                                            "minute for this item."}, {"Retry-After": "1", "Cache-Control": "no-store"})
        ask = {name: data.get(name) for name in ("list", "op", "key", "value")}

        def draw(page_row):
            list_row = read_row("SELECT * FROM page_lists WHERE page=? AND name=?", (pid, ask["list"]))
            if not list_row:
                raise PageRefused(404, f"{page_called(page_row)} doesn't have a list named {ask['list']}.")
            if ask["op"] in ("remove", "strike"):
                ask["value"] = None                 # the press takes none, so the screen shows none
            page_write_row(page_row, list_row, ask["op"], ask["key"], ask["value"], "owner", None, None,
                           channel=PAGE_NATIVE, look=True)      # no button for a write that the press would refuse
            body = page_press_body(page_row, ask)
            if (body["list"], body["key"]) != (ask["list"], ask["key"]):    # masked: no screen can say which row it is
                raise PageRefused(422, "Blocked: the list or the key of this row contains a saved login.")
            return body, *page_control_open(page_row, app_id, self.ui_device, place, "row", body, ask)
        drawn = self.ui_page_under_lock(pid, data["db"], draw)
        if drawn is not None:
            body, control, shown = drawn
            self.json(200, {"ok": True, "control": control, "shown": shown, "press": body},
                      {"Cache-Control": "no-store"})

    def ui_page_press(self, ref):
        """POST /ui/pages/PG-<id>/press (feature pages): the person pressed in the control {control}, which showed what
        {shown} is the hash of. The hub makes the one write of that control as the person's own hand, once
        (page_press_row). The id stands in the body and never in the path, because the hub's log keeps the path."""
        data = self.ui_page_sent({"db", "control", "shown"})
        if data is None:
            return
        pid = int(PAGE_REF.fullmatch(ref).group(1))
        pressed = self.ui_page_under_lock(pid, data["db"], lambda page_row: page_press_row(
            page_row, page_proof(self, data.get("control"), data.get("shown"))))
        if pressed is not None:
            done, again = pressed
            self.json(200, scrub({"ok": True, "db": data["db"], "page": f"PG-{pid}", **done,
                                  **({"replayed": True} if again else {})}), {"Cache-Control": "no-store"})

    def ui_page_wait(self, ref, query):
        """GET /ui/pages/PG-<id>/wait?db=<gen>&since=<rev>&wait=<sec> (feature pages): twin of ui_wait using
        PAGE_CHANGES and bounded PAGE_CHANGE_REVS (WAIT_MAX, WAIT_GATHER, no LOCK held while it waits, counted in
        PAGE_CHANGE_WAITS). After the wait it takes LOCK once, for ui_pages_again alone.
        An artifact that this hub does not hold whole has a wait too: so its app learns of the version that opens it."""
        generation = self.ui_pages_gate(query)
        if generation is None:
            return
        pid = int(PAGE_REF.fullmatch(ref).group(1))
        if not pages_shown(db_read("SELECT * FROM pages WHERE id=?", (pid,))):
            return self.json(404, {"error": f"Couldn’t find item PG-{pid}."})
        try:
            raw_wait = float(query.get("wait") if query.get("wait") not in (None, "") else WAIT_MAX)
            if not math.isfinite(raw_wait):
                raise ValueError("Enter a valid number.")
            wait = max(0.0, min(raw_wait, WAIT_MAX))
        except ValueError:
            return self.json(400, {"db": generation, "error": "Enter the wait time in seconds."})
        since = str(query.get("since") or "")
        if "." in since:
            boot, _, rev_s = since.partition(".")
            def ready():
                return boot != PAGE_CHANGE_BOOT or rev_s != str(page_rev_now(pid)) or STOPPING.is_set()
        elif since.isascii() and since.isdigit():
            want = int(since)
            def ready():
                return page_rev_now(pid) != want or STOPPING.is_set()
        else:
            def ready():
                return True
        with PAGE_CHANGES:
            PAGE_CHANGE_WAITS[0] += 1
            try:
                news = PAGE_CHANGES.wait_for(ready, timeout=wait)
            finally:
                PAGE_CHANGE_WAITS[0] -= 1
        if news and wait and not STOPPING.is_set():
            time.sleep(WAIT_GATHER)
        with LOCK:      # after a wait of up to WAIT_MAX the key and the word of its app are asked again
            refused = self.ui_pages_again()
        if refused:
            return self.json(*refused)
        token = page_rev_current(pid)       # before the revision, as in the GETs
        total_rev = (db_read_one("SELECT COALESCE(SUM(revision), 0) r FROM page_lists WHERE page=?",
                                 (pid,)) or {"r": 0})["r"]
        return self.json(200, {
            "db": generation,
            "page": f"PG-{pid}",
            "token": token,
            "revision": total_rev,
        }, {"Cache-Control": "no-store"})

    def ui_backup(self, query):
        """One copy of this fleet for the owner's own machine: the records, the owner's own configuration, a
        manifest and RESTORE.md, in one zip. It is made in a passing folder beside the records (copy_folder), sent
        from there in pieces, and the folder goes when the answer ends, also when the client went: no copy stays on
        the hub's server, and none is whole in its memory. So its size is bounded by the room on that disk and, for a
        client without X-Fleet-Zip64 (COPY_ZIP64), by the ZIP format that it reads, and not by a number of the hub's
        own. For such a client, records past the format's bound go into the copy as one packed member (a packed copy,
        copy_fits)."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        if not backups_enabled():
            return self.json(403, {"error": "Backups for the owner are turned off in Founderizer."})
        central = central_backup()          # owner feature central_vault: its socket is never asked under LOCK
        google_vault_ask()
        zip64 = self.headers.get(COPY_ZIP64, "").strip() == "1"     # F14 piece 8: this client reads Zip64
        # One copy in the making and on its way out at a time: each holds its files on the hub's disk until its answer
        # ends, and LOCK keeps a second request (the app and a tool, or a retry) waiting only while the first one
        # reads. So the second waits here for the whole of the first, with LOCK free for everybody else.
        with BACKUP_LOCK, copy_going("a copy goes to the owner's computer"):
            folder = None
            try:
                for last in (False, True):
                    ahead = pages_ahead()       # it reads the files of every artifact, so LOCK is free here
                    with LOCK:
                        if not last and pages_later(ahead):
                            continue            # a version came since: its bytes count too, so once more
                        # before anything is written: for a client without X-Fleet-Zip64 the format's bound, and the
                        # room on the disk
                        packed = copy_fits(zip64, pages_bytes(ahead))
                        folder = copy_folder()
                        read = backup_read(folder, central, packed, zip64, ahead)
                        break
                # the records, the sums and the compression: LOCK free
                path, manifest = backup_packed(read, folder, zip64)
                del read, ahead
                over = copy_over_restore(path, manifest, zip64)
                if over:
                    return self.json(413, {"error": over})
                size, digest = file_digest(path)
                t0 = now()
                with LOCK:      # before the first byte goes out: a confirm names this copy only once it is whole
                    copy_served(digest, size, t0, manifest["outputs"]["left"])
                    log("owner", f"took a copy of this fleet ({size} bytes, {len(manifest['files'])} files)")
                name = f"founderizer-{manifest['fleet_id']}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(t0))}.zip"
                return self.send_file(200, path, size, "application/zip", headers={
                    "X-Fleet-DB": generation, "X-Fleet-Backup-SHA256": digest, "Cache-Control": "no-store",
                    "X-Fleet-Fleet-Id": manifest["fleet_id"], "X-Content-Type-Options": "nosniff",
                    "Content-Disposition": f'attachment; filename="{name}"'})
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
            finally:
                if folder is not None:
                    shutil.rmtree(folder, ignore_errors=True)

    def ui_restore(self, query):
        """POST /ui/restore (owner API 1.5): the copy comes back. Its own request_id makes it idempotent, as an
        attachment upload is, because a restore that ran twice on a retry would be a second restart.

        `replace=yes` is needed to put a copy over a hub that already holds work; without it this is refused, so
        the ordinary case — a new machine standing in for a dead one — cannot touch a working fleet by mistake.
        The records the replacement puts aside are kept beside the database, because the owner asked for them.

        do_POST leaves the body unread. The owner's computer, the generation, the two headers and the room on the disk
        are checked from the head, and only then is the body read: into a file of a passing folder beside the records
        (copy_folder), in pieces, with a running SHA-256 and a time of silence (body_to), one upload at a time. A
        refusal to a stranger ends the connection with no byte of its body read; one to the owner's computer goes after
        its body was read and dropped, so that it reaches the app (refused_unread). The folder goes when the answer
        ends; a start removes one that a killed hub left."""
        self.close_connection = True        # its body is read here, after the checks, or never
        if not self.ui_allowed():
            return
        if cloud_mode():        # C2b-S7: a copy older than the owner's last renewal knows no certificate that he holds
            return self.refused_unread(*cloud_root_step_refusal())
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.refused_unread(409, refusal_words.answer("hub_changed_sending"))
        if not backups_enabled():
            return self.refused_unread(403, {"error": "Backups for the owner are turned off in Founderizer."})
        client = self.headers.get("X-Fleet-Client", "").strip()
        if not client or len(client) > 128:
            return self.refused_unread(400, {"error": "X-Fleet-Client is required (at most 128 characters)"})
        request_id = str(self.headers.get("X-Fleet-Request-Id", "")).strip().lower()
        try:
            if str(uuid.UUID(request_id)) != request_id:
                raise ValueError()
        except (ValueError, AttributeError):
            return self.refused_unread(400, {"error": "X-Fleet-Request-Id must be a UUID"})
        n = int(self.headers.get("Content-Length") or 0)       # a whole number of 0 or more: do_POST read it
        if n < 1:
            return self.refused_unread(400, {"error": "Send the backup file with this request."})
        try:
            restore_room(records_folder(), n)
        except Refusal as e:
            return self.refused_unread(e.status, refusal_body(e))
        early = config_restore_head()       # what step (c) refuses needs no body: no byte of it kept, no wait
        if early is not None:
            return self.refused_unread(*early)
        replace = query.get("replace") == "yes"
        with RESTORE_LOCK, copy_going("a copy comes back from the owner's computer"):
            folder = copy_folder()
            try:
                path = os.path.join(folder, COPY_ZIP)
                digest = self.body_to(path, n)
                if digest is None:
                    return          # the client went, or sent nothing for COPY_IDLE seconds: no answer reaches it
                self.close_connection = False
                # The copy itself is the body of this command, so the record keeps its digest: the same UUID with
                # another copy is a different command and is refused, as every other owner command's body is.
                asked = json.dumps({"sha256": digest, "bytes": n, "replace": replace}, sort_keys=True)
                with kit_lock():            # a replay and the two 409s before the unpack, which takes minutes
                    early = restore_settled(request_id, asked, client, replace)
                if early is not None:
                    return self.json(*early)
                # The unpack of the records, its fsync and SQLite's check of the records hold no LOCK: under kit_lock
                # every route, the tick and each agent's call waited for them (the hub-side second reader's note 1, 22
                # November 2026). They hold KIT, the turn of the writes of the fleet's files, from the unpack to the
                # commit of the copy's files. A writer that takes its turn waits for all of it and lands after the
                # restore, as before: an owner command that takes a turn, a tool of KIT_TOOLS, an agent's knowledge or
                # skill, the files of a delivery, the page refresher (round 2, R2-4; round 3, R3-1). A writer that
                # holds LOCK and not KIT does not wait (KIT's rule, commit_kit_file): the mark of a flight (FLIGHT,
                # kit_flying) refuses its commit (KIT_BUSY_RESTORE) or makes it skip its pass to the next tick, so
                # it writes nothing of the fleet's files until the copy's files are staged, and the copy goes over
                # nothing. No path holds LOCK and then waits for KIT, so this waits for nobody in turn.
                reply = None
                try:
                    # The look of step (c) goes first, waited for outside KIT and LOCK (the validator's CH-S14), for up
                    # to CODE_RESTORE_LOOK seconds: a look holds CODE_KEYED_LOOK and may wait for LOCK, and no holder of
                    # it waits for KIT or for anything that this restore holds (route 2's builds run outside it), so no
                    # look runs during the staging.
                    if not CODE_KEYED_LOOK.acquire(timeout=CODE_RESTORE_LOOK):
                        reply = (503, {"error": CODE_RESTORE_BUSY}, {"Retry-After": str(CODE_RESTORE_RETRY)})
                    else:
                        with config_keyed_looked(), KIT:
                            with LOCK:
                                FLIGHT["thread"], FLIGHT["restore"] = threading.get_ident(), True
                            try:
                                try:
                                    bundle = bundle_unpacked(path, CFG["db_path"])
                                except Refusal as e:
                                    reply = (e.status, refusal_body(e))
                                if reply is None:
                                    with kit_lock():    # commits the copy's files, in the turn of hub writes (KIT)
                                        # The flight ends only now that the staging holds LOCK: a tick's pass between
                                        # the unpack and this moment would commit, and the copy would go over it (H-3).
                                        FLIGHT["thread"], FLIGHT["restore"] = None, False
                                        early = restore_settled(request_id, asked, client, replace)
                                        if early is not None:
                                            reply = early
                                        else:
                                            try:
                                                staged = bundle_staged(bundle, CFG["db_path"], commit_kit_file, replace)
                                            except Refusal as e:
                                                retry = getattr(e, "retry", None)
                                                reply = (e.status, refusal_body(e),
                                                         {"Retry-After": str(retry)} if retry else None)
                                            else:
                                                result = dict(staged, ok=True,
                                                              restarting=bool(CFG.get("hub_restart", HUB_RESTART)))
                                                session = (self.headers.get("X-Fleet-Session") or "").strip() or None
                                                if session is not None and not OWNER_SESSION.fullmatch(session):
                                                    session = None
                                                q("INSERT INTO ui_controls(request_id,route,body,client,created,"
                                                  "result,hand,session) VALUES(?,?,?,?,?,?,?,?)",
                                                  (request_id, "restore", asked, client, now(), json.dumps(result),
                                                   request_hand(client, self.request_device(), None, None, session),
                                                   session))
                                                log("owner", f"restored fleet {staged['fleet_id']} from a copy "
                                                             f"({staged['records_bytes']} bytes of records, "
                                                             f"{len(staged['files'])} files)"
                                                             + (" over this hub's own work" if replace else ""))
                                                restart_hub_soon(None, None, always=True)
                                                reply = (200, dict(result, replayed=False))
                            finally:
                                with LOCK:
                                    FLIGHT["thread"], FLIGHT["restore"] = None, False
                finally:
                    part_gone(CFG["db_path"])       # staged: it has its name, and this finds none
            finally:
                shutil.rmtree(folder, ignore_errors=True)
        return self.json(*reply)

    def body_to(self, path, n):
        """The `n` bytes of this request's body into the new file `path` (O_EXCL, O_NOFOLLOW, mode 600), read in pieces
        of COPY_PIECE, never whole in memory: their SHA-256, or None when the client went, or sent nothing for
        COPY_IDLE seconds (the main handler's own time, Handler.timeout, is shorter)."""
        digest, kept = hashlib.sha256(), self.connection.gettimeout()
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
            try:
                self.connection.settimeout(COPY_IDLE)
                while n:
                    try:
                        piece = self.rfile.read(min(COPY_PIECE, n))
                    except OSError:
                        piece = b""
                    if not piece:
                        return None
                    digest.update(piece)
                    out.write(piece)
                    n -= len(piece)
                    copy_moved()
            finally:
                with contextlib.suppress(OSError):
                    self.connection.settimeout(kept)
        return digest.hexdigest()

    def refused_unread(self, status, body, headers=None):
        """The answer to the owner's computer for a request whose body this hub has not read yet (ui_restore): first the
        whole stated body is read and dropped (body_dropped), then the answer goes. A server that answers and ends the
        connection while an upload still sends gives that upload a lost connection in URLSession in place of the
        answer, and the Mac app then waits for a new generation and never shows the hub's words, or reads an old
        generation's 409 as a restore that landed (the validator's finding 1 of piece 3, 22 November 2026): before this
        route read its body from its head, the hub read every body before its answer. Only the owner's computer gets
        here (each call stands after ui_allowed), so no stranger's byte is read; no byte is kept, in memory or on the
        disk. A client that goes, or sends nothing for COPY_IDLE seconds, gets no answer."""
        with copy_going("a copy comes back from the owner's computer"):     # its body: a restart waits for it
            dropped = self.body_dropped(int(self.headers.get("Content-Length") or 0))
        if dropped:
            self.json(status, body, headers)

    def body_dropped(self, n):
        """The `n` bytes of this request's body read in pieces of COPY_PIECE and dropped: True when all came, False when
        the client went, or sent nothing for COPY_IDLE seconds."""
        kept = self.connection.gettimeout()
        try:
            self.connection.settimeout(COPY_IDLE)
            while n:
                try:
                    piece = self.rfile.read(min(COPY_PIECE, n))
                except OSError:
                    piece = b""
                if not piece:
                    return False
                n -= len(piece)
                copy_moved()
            return True
        finally:
            with contextlib.suppress(OSError):
                self.connection.settimeout(kept)

    def ui_backup_confirm(self):
        """The client saved and checked the copy: one of the copies that this hub served lately (served_copies), with
        whether it carries the fleet's access key (`keyed`) and who saved it (`maker`), both optional for an older
        client (copy_confirmed). The answer's `backup` is that copy, also when a newer one was confirmed already."""
        def read(data):
            digest, size = data.get("sha256"), data.get("bytes")
            if not (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)) or \
                    isinstance(size, bool) or not isinstance(size, int) or size < 1:
                raise ValueError("sha256 and bytes of the saved copy are required")
            keyed, maker = data.get("keyed"), data.get("maker")
            if keyed is not None and not isinstance(keyed, bool):
                raise ValueError("keyed must be true or false")
            if maker is not None and maker not in BACKUP_MAKERS:
                raise ValueError("Choose one of these providers: " + ", ".join(BACKUP_MAKERS) + ".")
            if keyed is True and maker != "mac":
                raise ValueError("Only Founderizer on your Mac can include your team’s access key in a backup.")
            # A confirm that does not say whether its copy has the key counts as one with it only from an older Mac
            # app (copy_confirmed): a client that names its maker is of this version and says it, and an older owner
            # command (the hand "tool") or any other program never adds the key.
            client = self.headers.get("X-Fleet-Client", "").strip()
            session = (self.headers.get("X-Fleet-Session") or "").strip() or None
            if keyed is None and (maker is not None or
                                  request_hand(client, self.request_device(), None, None,
                                               session) != "app"):
                keyed = False
            return {"sha256": digest, "bytes": size, "keyed": keyed, "maker": maker}

        def act(body):
            if not backups_enabled():
                raise Refusal(403, "Backups for the owner are turned off in Founderizer.")
            receipt = next((r for r in reversed(served_copies())
                            if (r.get("sha256"), r.get("bytes")) == (body["sha256"], body["bytes"])), None)
            if receipt is None:
                raise Refusal(409, "Founderizer can’t verify this backup. Download it again.")
            return {"backup": copy_confirmed(receipt, body["keyed"], body["maker"])}
        return self.ui_command("backups/confirm", read, act)

    def ui_company_templates(self, query):
        """GET /ui/company/templates (owner feature company_assistant): the 5 starter Living Company templates."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        return self.json(200, {"templates": canvas_assistant.starter_templates()}, {"Cache-Control": "no-store"})

    def ui_company_assistant_propose(self):
        """POST /ui/company/assistant/propose (owner feature company_assistant): proposal-only Living Company turn.

        Validates secret-leak rules, V4-M10 website safety, and V5-M4 Manager protection without ever mutating team.json.
        """
        if not self.ui_allowed():
            return
        try:
            data = json.loads((self.body() or b"{}").decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self.json(400, {"error": "invalid_json", "message": "Request body must be valid JSON."})
        if not isinstance(data, dict):
            return self.json(400, {"error": "invalid_json", "message": "Request body must be a JSON object."})
        generation = kv_get("db_id")
        if data.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        # While the first job runs, the live team is the canvas: a client's nodes could hide the first agent and pass
        # a second one (the Day-0 bypass), and each card holds the Manager + 1 Specialist (canvas_assistant first_job).
        first_job = first_jobs_open()
        with LOCK:
            nodes = data.get("nodes") if isinstance(data.get("nodes"), list) and not first_job else \
                canvas_assistant.team_to_canvas_nodes(TEAM)
        try:
            result = canvas_assistant.propose_turn(
                message=data.get("message"),
                current_nodes=nodes,
                company_name=str(data.get("company_name") or ""),
                model_output=data.get("model_output"),
                website=data.get("website"),
                first_job=first_job,
            )
        except canvas_assistant.CanvasError as e:
            return self.json(400, {"error": e.code, "message": e.message}, {"Cache-Control": "no-store"})
        return self.json(200, result, {"Cache-Control": "no-store"})

    def ui_need_talk(self, need_id):
        """POST /ui/needs/<id>/talk (owner feature need_clarify, owner API 1.272): the owner's message under one open
        card, apart from his answer. The owner, 20 November 2026: "a button link, that then shows the extra text
        input", and "Keep Your answer too": it goes to the manager, which replies under the card (discuss_need), and
        the item stays open until he answers it (need_talk_said)."""
        session = (self.headers.get("X-Fleet-Session") or "").strip() or None      # ui_command checks its form
        hand = request_hand(self.headers.get("X-Fleet-Client", "").strip(), self.request_device(),
                            None, None, session)
        return self.ui_command(f"needs/{need_id}/talk", lambda data: need_talk_read(need_id, data),
                               lambda body: need_talk_said(body, hand=hand, session=session), receipt=TALK_RECEIPT)

    def ui_need_later(self, need_id):
        """POST /ui/needs/<id>/later (owner feature need_later, owner API 1.428): sets an open card aside until a
        future time, or clears it when `until` is null. Only the owner's own app or enrolled device may call it."""
        def read(data):
            owners_own_hand(self, NEED_LATER_HAND, "POST /ui/needs/<id>/later")
            return need_later_read(need_id, data)
        session = (self.headers.get("X-Fleet-Session") or "").strip() or None
        hand = request_hand(self.headers.get("X-Fleet-Client", "").strip(), self.request_device(),
                            None, None, session)
        return self.ui_command(f"needs/{need_id}/later", read, lambda body: need_later_set(body, hand=hand))

    def ui_events(self, task_id, query):
        """One task's runtime thread records, in hub order, from a cursor. The Release B form (SPEC-V34 B3.4,
        events_read_form): tail=1, the event_id slice, clean_hidden=1 and mcp_pack=2."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        if not re.fullmatch(r"[1-9][0-9]{0,18}", task_id) or int(task_id) > OWNER_READ_MAX:
            return self.json(400, {"error": "Choose a valid task."})
        try:
            form = events_read_form(query)
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        if form is None:
            try:
                after = int(query.get("after") or 0)
                limit = int(query.get("limit") or 200)
                if after < 0 or not 1 <= limit <= 500:
                    raise ValueError()
            except ValueError:
                return self.json(400, {"error": "Enter a starting number of 0 or more and a limit of 1 to 500."})
            if after > OWNER_READ_MAX:          # SQLite's INTEGER holds no more (SPEC-V34 3.A4.5): 400, not 500
                return self.json(400, {"error": f"The starting number cannot exceed {OWNER_READ_MAX}."})
        if not q1("SELECT id FROM tasks WHERE id=?", (int(task_id),)):
            return self.json(404, refusal_words.answer("no_such_task"))
        if form is not None:
            try:
                return self.json(200, events_read(int(task_id), form, generation), {"Cache-Control": "no-store"})
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
        rows = q("SELECT * FROM thread_events WHERE task=? AND id>? ORDER BY id LIMIT ?", (int(task_id), after, limit + 1))
        events = [thread_event_public(r) for r in rows[:limit]]
        answer = dict(db=generation, task=int(task_id), events=events, next=events[-1]["id"] if events else after,
                      more=len(rows) > limit)
        if raw_gone(int(task_id)):
            answer["let_go"] = True     # F14-3: the steps of its sessions are let go, and their frame records stay
        return self.json(200, scrub(answer), {"Cache-Control": "no-store"})

    def ui_command(self, route, read, act, limit=65536, keep=None, outside=None, kit=False, unlocked=False,
                   receipt=None, ready=None, public=None, check_stored_db=False, before=None, still=None):
        """Owner task controls. The same UUID, generation and client rules as owner messages.
        An exact repeat returns the first result; a refused command leaves no record. keep(result): what the hub keeps
        of a result that must not be stored whole (a link code); a repeat returns that.

        outside(body): a call that must not run under LOCK, which is the central vault's socket (central_call). It
        runs after the claim, with LOCK released, and act then takes its answer under LOCK: act(body, answer). A
        Refusal from either leaves no record, as one from act always did, and a command without it runs as before.

        kit: act can write the hub's files (commit_kit_file) or move the hub checkout. It then runs in the turn of
        those writes (KIT), after a write that runs its git now. A command that writes no such file takes no turn, so
        that it never waits for an agent's knowledge write or a delivery's files, which take it without LOCK.

        unlocked (True, or a function of the body): act's commit_kit_file runs its fetch, clone, commit and push
        without LOCK, so that the state read and every other caller do not wait for git (commit_kit_file). Only for
        an act whose steps stay right when other callers run between its reads before the commit and its steps after
        it: it reads the hub's files and writes them in its turn (KIT), which no other write enters, and nothing that
        it checks in the records (no open task, no running job, an agent that is not being removed) is what it must
        find unchanged after the commit. A delete or a rename of an agent holds LOCK for its whole commit (TeamLock),
        and an act that refuses for an open task keeps LOCK too. Such a command takes effect when its commit lands,
        before its answer, as before: a call that comes during its git reads the team before it, as a call that came
        a moment before the command does. So a grant taken back or a switch turned off stops new calls from its
        answer on, a few seconds later than when other calls waited for its git.

        act() is not a database write alone: it commits team.json, it reaches a helper, it fetches a page. So it
        cannot join the transaction that keeps the receipt, and the receipt used to be written after it with a
        commit of its own -- a hub that died in between left the action applied with no receipt, and the same
        request_id then did the action a second time. So the row is claimed first, with an empty result, and filled
        in afterwards: a repeat that finds the claim unfilled is told the outcome is not known, which is the same
        thing the fleet tells an agent about its own cut-off call (resolve_outcome, rule 9).

        receipt: the Receipt of a route of bounded write receipts (SPEC-V34 3.A2.2), whose query takes
        compact_receipt=0|1 and, on a route with a base_revision, base_revision_auto=0|1 (receipt_flags, 400 for
        another value). command_run says what they do; a call without them answers as before.

        The route checks who calls and the request's shape, and reads its body; command_run does the rest, and the
        connected apps call it too. Only the stop tool checks schema readiness after authorization, before a claim."""
        if not self.ui_allowed():
            return
        if ready is not None and not ready():
            return self.json(503, refusal_words.answer("chat_stop_tool_unavailable"))
        try:
            compact, auto = receipt_flags(self.route()[1], receipt) if receipt else (False, False)
        except ValueError as e:
            return self.json(400, refusal_body(e))
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self.json(415, {"error": "application/json required"})
        if len(self.body()) > limit:
            return self.json(413, {"error": "There’s too much to send at once. Try sending less at a time."})
        data = self.form()
        client = self.headers.get("X-Fleet-Client", "").strip()
        if not client or len(client) > 128:
            return self.json(400, {"error": "X-Fleet-Client is required (at most 128 characters)"})
        session = self.request_session()
        if session is False:
            return
        request_id = data.get("request_id")
        try:
            if not isinstance(request_id, str) or str(uuid.UUID(request_id)) != request_id.lower():
                raise ValueError()
        except (ValueError, AttributeError):
            return self.json(400, {"error": "request_id must be a UUID"})
        request_id = request_id.lower()
        try:
            body = read(data)
        except ValueError as e:
            return self.json(400, refusal_body(e))
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        return self.json(*command_run(route, request_id, client, data.get("db"), body, act, keep, outside,
                                      kit=kit, unlocked=unlocked, session=session, public=public,
                                      check_stored_db=check_stored_db, before=before, still=still,
                                      hand=request_hand(client, self.ui_device, None, None,
                                                      session), receipt=receipt, compact=compact, auto=auto))

    def ui_control(self, task_id):
        return self.ui_command(f"tasks/{task_id}/control", lambda data: task_control_read(task_id, data),
                               lambda body: task_control_act(task_id, body))

    def ui_steer(self, task_id):
        """Owner steering for one open task: an inbox message to its session, with its files (owner API 1.223), and a
        copy to its requester."""
        client = self.headers.get("X-Fleet-Client", "").strip()
        # ui_command checks who calls first, and then the session's form, so this read stands behind both
        session = (self.headers.get("X-Fleet-Session") or "").strip() or None
        # the device that ui_allowed found by the address and the key, read when act runs, after that check: a reading
        # of the address here came before it, and a device removed in between named the steer's place
        found = {}

        def read(data):
            body = task_steer_read(task_id, data)
            found["check"] = steer_handoff_ahead(task_id, body, data.get("db"), client, session,     # before LOCK
                                                 self.ui_device)
            return body
        return self.ui_command(f"tasks/{task_id}/steer", read,
                               lambda body: task_steer_act(task_id, body, client, session=session,
                                                           device=self.ui_device, check=found["check"]))

    def ui_chat_stop(self, agent):
        """POST /ui/chats/<agent>/stop (owner feature chat_stop): the owner's press of Stop in the chat box while the
        agent works on his message (chat_stop_act), by the rules of a task's control: an exact repeat gives its first
        answer with replayed true."""
        client = self.headers.get("X-Fleet-Client", "").strip()
        # ui_command checks who calls first, and then the session's form, so this read stands behind both
        session = (self.headers.get("X-Fleet-Session") or "").strip() or None
        hand = request_hand(client, self.request_device(), None, None, session)
        return self.ui_command(f"chats/{agent}/stop", lambda data: chat_stop_read(agent, data),
                               lambda body: chat_stop_act(agent, body, hand))

    def ui_chat_stop_tool(self, agent):
        """A separate path lets older Hubs reject this command before any press."""
        return self.ui_command(f"chats/{agent}/stop-tool", lambda data: chat_stop_read(agent, data),
                               lambda body: chat_stop_act(agent, body, CALL.hand, include_closed_older=True),
                               ready=chat_stop_tool_ready, keep=stop_tool_keep, public=stop_tool_public,
                               check_stored_db=True)

    def ui_chat_stop_outcome(self, stop_uid, query):
        """Read a press and its older messages from the same generation and the same instant."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            if str(uuid.UUID(stop_uid)) != stop_uid:
                raise ValueError()
        except ValueError:
            return self.json(400, {"error": "stop_uid must be a lowercase UUID"})
        after, limit = query.get("after", "0"), query.get("limit", "20")
        if not re.fullmatch(r"[0-9]{1,19}", after) or int(after) > 9223372036854775807:
            return self.json(400, {"error": "Enter a whole number from 0 to 9223372036854775807 as the starting point."})
        if not re.fullmatch(r"[0-9]{1,19}", limit) or not 1 <= int(limit) <= 50:
            return self.json(400, {"error": "Enter a whole number from 1 to 50."})
        if query.get("clean_hidden") not in (None, "0", "1"):
            return self.json(400, {"error": "clean_hidden must be 0 or 1"})
        with LOCK:
            generation = kv_get("db_id")
            if query.get("db") != generation:
                return self.json(409, refusal_words.answer("hub_changed"))
            if not chat_stop_tool_ready():
                return self.json(503, refusal_words.answer("chat_stop_tool_unavailable"))
            row = read_row("SELECT * FROM chat_stops WHERE stop_uid=?", (stop_uid,))
            if row is None:
                return self.json(404, refusal_words.answer("no_such_chat_stop"))
            candidates, total = chat_stop_siblings(row, int(after), int(limit))
        page = chat_stop_page(generation, row, candidates, total, int(limit), query)
        return self.json(200, page, {"Cache-Control": "no-store"})

    def ui_outcome(self, outcome_id):
        def read(data):
            finding, note = data.get("finding"), data.get("note", "")
            if finding not in ("done", "not_done"):
                raise ValueError("Mark the work as done or incomplete.")
            if not isinstance(note, str) or len(note) > 2000:
                raise ValueError("Keep the note to 2,000 characters or fewer.")
            return {"outcome": outcome_id, "finding": finding, "note": note.strip()}

        def act(body):
            if not q1("SELECT id FROM outcomes WHERE id=?", (outcome_id,)):
                raise Refusal(404, "Couldn’t find this result.")
            try:
                o = settle_outcome(outcome_id, body["finding"], "owner", body["note"])
            except ToolError as e:
                raise Refusal(409, str(e)) from None
            t = q1("SELECT * FROM tasks WHERE id=?", (o["task"],))
            if t:
                outcomes_settled_line(t, "owner")
            return {"outcome": dict(o)}
        return self.ui_command(f"outcomes/{outcome_id}", read, act)

    def ui_submit(self, need_id=None):
        if not self.ui_allowed():
            return
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self.json(415, {"error": "application/json required"})
        if len(self.body()) > 65536:
            return self.json(413, {"error": "There’s too much to send at once. Try sending less at a time."})
        data = self.form()
        session = self.request_session()
        if session is False:
            return
        cloud_tbs = self._cloud_cert["tbs_sha256"] if (getattr(self, "cloud_socket", False) and
                                                       getattr(self, "_cloud_cert", None)) else None
        return self.json(*phone_submit(data, self.headers.get("X-Fleet-Client", "").strip(), need_id,
                                       None if cloud_tbs else self.client_address[0], session=session,
                                       device=self.ui_device, cloud_tbs=cloud_tbs,
                                       device_key=self.ui_device_key()))

    def ui_chat_apps(self, query):
        """GET /ui/chat-apps: Pause all, when the bridge last called, and each account."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            t0 = now()
            result = {"db": generation, "paused": chat_paused(), "bridge_seen": float(kv_get("bridge_seen") or 0) or None,
                      "inbound_today": chat_count("*", "inbound", t0), "accounts": chat_accounts_view(t0)}
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_chat_pause(self):
        """POST /ui/chat-apps/pause: Pause all stops every inbound message and every outbound item at once."""
        def read(data):
            self.only(data, ("paused",))
            if not isinstance(data.get("paused"), bool):
                raise ValueError("Choose whether to pause this.")
            return {"paused": data["paused"]}

        def act(body):
            kv_set("chat_apps_paused", "1" if body["paused"] else None)
            log("owner", "paused all chat apps" if body["paused"] else "resumed all chat apps")
            return {"paused": body["paused"]}
        return self.ui_command("chat-apps/pause", read, act)

    def ui_chat_link(self, aid, action):
        """POST /ui/chat-apps/<id>/link and /unlink: one link or unlink item for the bridge (WhatsApp only). A link's
        QR binds the phone that scans it to the fleet's number, and an unlink takes the number's link away, so only the
        owner's own hand asks for either (outside_bind_allowed; the Door's ruling of 28 November 2026, UI-API.md 1.395):
        an AI session or a program gets 409 whatsapp_from_tool."""
        def read(data):
            self.only(data, ())
            hand = self.owner_hand()
            if not outside_bind_allowed(hand, "whatsapp_link"):
                hand_refused(hand, "whatsapp_from_tool", f"a WhatsApp {action} of {shown_account(aid)}",
                             self.client_address[0])
                raise Refusal(409, code="whatsapp_from_tool")
            return {"account": aid, "action": action}

        def act(body):
            acc = chat_apps().get(aid)
            if not acc:
                raise Refusal(404, "Couldn’t find this messaging account.")
            if acc["app"] != "whatsapp":
                raise Refusal(409, f"{action} is for a WhatsApp account.")
            with transaction():
                if action == "link":    # the bridge's next report answers this request: an earlier error is not its answer
                    DB.execute("DELETE FROM chat_link WHERE account=?", (aid,))
                item = chat_queue(action, aid, now())
            log("owner", f"asked the bridge to {action} {aid}")
            return {"id": aid, "outbound": item}
        return self.ui_command(f"chat-apps/{aid}/{action}", read, act)

    def ui_chat_link_state(self, aid, query):
        """GET /ui/chat-apps/<id>/link: the link state and the current QR text. The QR text is only here.

        The QR binds the phone that scans it to the fleet's WhatsApp number, the power of an owner code, so only the
        owner's own hand reads it (outside_bind_allowed; the Door's ruling of 28 November 2026, UI-API.md 1.395): a
        request whose label or session is an AI session's or a program's gets 409 whatsapp_from_tool, and so does one
        with no label, the owner tools' reads (OWNER_TOOL_AGENTS) and a program's alike. The release order: the Mac
        app of before this release reads the QR with no label at all, so a read with no label is still served to the
        old app's own User-Agent (QR_OLD_APP), below the newest build of the app that read it with its label
        (qr_label_build): the gap closes by itself once the updated app has opened the WhatsApp page, for honest
        programs only (a program that sends an old build's User-Agent still reads it)."""
        if not self.ui_allowed():
            return
        label = self.headers.get("X-Fleet-Client", "").strip()
        session = self.request_session()
        if session is False:
            return
        agent_words = self.headers.get("User-Agent", "")
        older = QR_OLD_APP.match(agent_words)
        if label or session:
            hand = request_hand(label, self.ui_device, None, None, session)
            if owner_force(hand) and older:         # this build of the app sends its label: no later one goes without
                qr_label_build_seen(int(older.group(1)))
        else:
            hand = None if older and int(older.group(1)) < qr_label_build() else \
                "tool" if agent_words.startswith(OWNER_TOOL_AGENTS) else "other"
        if hand is not None and not outside_bind_allowed(hand, "whatsapp_link"):
            hand_refused(hand, "whatsapp_from_tool", f"a read of the WhatsApp QR of {shown_account(aid)}",
                         self.client_address[0])
            return self.json(409, refusal_words.answer("whatsapp_from_tool"))
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        acc = chat_apps().get(aid)
        if not acc:
            return self.json(404, {"error": "Couldn’t find this messaging account."})
        if acc["app"] != "whatsapp":
            return self.json(409, {"error": "You can only link a WhatsApp account here."})
        row = q1("SELECT * FROM chat_link WHERE account=?", (aid,))
        live = row and row["state"] == "waiting" and (row["expires"] is None or row["expires"] > now())
        return self.json(200, {"db": generation, "state": row["state"] if row else None, "qr": row["qr"] if live else None,
                               "expires": row["expires"] if row else None, "error": row["error"] if row else None},
                         {"Cache-Control": "no-store"})

    def ui_chat_token(self, aid):
        """POST /ui/chat-apps/<id>/token (16.5, 19.1): the owner's Discord or Telegram bot token from the app, or
        delete: true. The hub
        writes <chat-apps>/<id>.json (mode 600, a temp file and a rename) and registers the token's fingerprint, so that
        guard refuses it in every text. The token is never logged, returned or kept: the command receipt keeps only the
        SHA-256 of the body, for the replay check.

        The token is the bot that the account's people and the owner write to, so a save that replaces a token, a
        delete, and a save for an account that held a token or took a message are the owner's own hand's
        (outside_bind_allowed; the Door's ruling of 28 November 2026, UI-API.md 1.395): an AI session or a program gets
        409 token_from_tool.
        A tool's first save of a new account's token (chat_token_first) stays open, for the owner tools' guide, and
        both its command (hand, ui_controls) and its log line keep the hand."""
        made = {}

        def read(data):
            self.only(data, ("token", "delete"))
            if "delete" in data:
                if data["delete"] is not True or "token" in data:
                    raise ValueError("a delete sends only delete: true")
                return {"account": aid, "delete": True}
            token = data.get("token")
            if not isinstance(token, str) or not (DISCORD_TOKEN.fullmatch(token) or TELEGRAM_TOKEN.fullmatch(token)):
                raise ValueError("Enter a Discord or Telegram bot key. Discord keys have 50 to 100 characters and use "
                                 "letters, numbers, periods, underscores or hyphens. Telegram keys start with the bot "
                                 "number followed by a colon and the key. Slack keys won't work.")
            made["token"] = token
            return {"account": aid, "sha256": hashlib.sha256(json.dumps({"account": aid, "token": token},
                                                                        sort_keys=True).encode()).hexdigest()}

        def act(body, _vault=None):
            acc = chat_apps().get(aid)
            if not acc:
                raise Refusal(404, "Couldn’t find this messaging account.")
            if acc["app"] not in ("discord", "telegram"):
                raise Refusal(409, code="token_bot_account")
            # Each app's own form (19.1): a Telegram token has a colon, which no Discord token has.
            if not body.get("delete") and not (DISCORD_TOKEN if acc["app"] == "discord" else TELEGRAM_TOKEN).fullmatch(
                    made["token"]):
                raise Refusal(400, f"This isn’t a valid {CHAT_APP_NAMES[acc['app']]} bot key.")
            folder = CFG["chat_apps_dir"]
            path = os.path.join(folder, aid + ".json")
            replaced = os.path.exists(path)
            # The Door's ruling of 28 November 2026 (UI-API.md 1.395): a tool's save is the account's first bind only
            # (chat_token_first); a replace and a delete are the owner's own
            owner = owner_force(CALL.hand)
            held = None if body.get("delete") else chat_token_now(aid)[1]
            same = held is not None and hmac.compare_digest(held.encode(), made["token"].encode())
            if same and not owner:
                # the same token again, as a session sends it after an outcome that it did not learn (save_bot_token's
                # words): no change, and nothing is written; the owner's own Save of it confirms it (below)
                return {"id": aid, "set": True, "replaced": False, "confirmed": chat_account_confirmed(aid, acc)}
            if not outside_bind_allowed(CALL.hand, "bot_token", account=aid,
                                        first=not body.get("delete") and not replaced):
                hand_refused(CALL.hand, "token_from_tool", f"a {CHAT_APP_NAMES[acc['app']]} token of {aid}",
                             self.client_address[0])
                raise Refusal(409, code="token_from_tool")
            marked = owner and self.headers.get(TOKEN_FROM_CARD, "").strip() == "1"
            if marked and not body.get("delete") and read_row("SELECT 1 FROM kv WHERE k=?",
                                                              (chat_token_seen_key(made["token"]),)):
                # the Door's ruling of 28 November 2026: the token of an unconfirmed save was seen by whoever saved it,
                # and a session that a page's words steer can tell the owner to paste it from a file, so its paste is no
                # proof: the owner resets it and pastes the new one. Nothing is written.
                raise Refusal(409, code="token_seen")
            if body.get("delete"):
                kv_set(CHAT_TOKEN_CONFIRMED + aid, None)
                # UI-API.md 1.395: the bridge's last report names the bot that goes, and a code's link would go to it
                q("DELETE FROM chat_status WHERE account=?", (aid,))
                if replaced:
                    remove_secret_file(path)
                log("owner", f"removed the {CHAT_APP_NAMES[acc['app']]} token of {aid}" if replaced else
                    f"had no {CHAT_APP_NAMES[acc['app']]} token of {aid}")
                return {"id": aid, "set": False, "replaced": replaced}
            token = made["token"]
            unready = google_key_ready()
            if unready:
                raise google_file_refusal(unready)
            before = chat_token_now(aid)[1]
            label = fingerprint_label(f"chat-app:{aid}", "token")
            salt = fingerprint_salt(label)
            register_fingerprints(f"chat-app:{aid}", [{"kind": "token", "len": len(token),
                                                       "hash": hashlib.sha256((salt + token).encode()).hexdigest(),
                                                       "tag": scan_tag_here(token)}])
            try:
                chat_token_store(aid, token, path=path)
            except GoogleKeyError:
                raise google_file_refusal(refusal_words.words("google_file_key")) from None
            # UI-API.md 1.395: only the owner's own Save on the bot's token page confirms a token (its mark,
            # TOKEN_FROM_CARD); a save of any other hand, and one of the app's label with no mark (an app of before this
            # version, whose relay of a tool's save sends the app's label too), saves it and confirms nothing
            confirms = marked
            if confirms:
                kv_set(CHAT_TOKEN_CONFIRMED + aid, chat_token_mark(aid, token))
            elif not (before is not None and hmac.compare_digest(before.encode(), token.encode()) and
                      chat_account_confirmed(aid, acc)):
                # a save that confirms nothing: the mark goes, but for the same token that was confirmed already (an
                # app of before this version saves it again), and the token is one that its saver saw
                kv_set(CHAT_TOKEN_CONFIRMED + aid, None)
                kv_set(chat_token_seen_key(token), repr(now()))
            if before is None or not hmac.compare_digest(before.encode(), token.encode()):
                # UI-API.md 1.395: the bridge's last report names the bot of the token before, and a code made before
                # its next report would name that bot
                q("DELETE FROM chat_status WHERE account=?", (aid,))
            log("owner", f"saved the {CHAT_APP_NAMES[acc['app']]} token of {aid}" +
                (" in place of the earlier one" if replaced else "") +
                ("" if owner else f", its first, from a hand that is not the owner's ({request_via(CALL.hand)})") +
                ("" if confirms else ", unconfirmed"))
            return {"id": aid, "set": True, "replaced": replaced, "confirmed": chat_account_confirmed(aid, acc)}
        return self.ui_command(f"chat-apps/{aid}/token", read, act, outside=lambda _body: google_vault_ask())

    def ui_github_app(self):
        """POST /ui/github-app (owner feature github_app): the App ID and the App's own private key from the app, or
        delete: true. The hub writes them as one mode-600 file of the hub user on this customer's own hub machine;
        Founderizer holds nothing of it, and the owner opens no console for it.

        The key is never logged, returned or kept: the command receipt keeps the App ID and the key's SHA-256, for
        the replay check, exactly as the sign-in code route keeps its code's. A key that openssl cannot sign with
        never replaces the key that is in place."""
        made = {}

        def read(data):
            self.only(data, ("app_id", "key", "delete"))
            if "delete" in data:
                if data["delete"] is not True or "app_id" in data or "key" in data:
                    raise ValueError("a delete sends only delete: true")
                return {"delete": True}
            app_id = data.get("app_id")
            if isinstance(app_id, int) and not isinstance(app_id, bool):
                app_id = str(app_id)
            if not isinstance(app_id, str) or not GITHUB_APP_ID.fullmatch(app_id.strip()):
                raise ValueError("app_id must be the App ID that GitHub shows on the App's page")
            key = data.get("key")
            if not isinstance(key, str) or not 128 <= len(key) <= 16384:
                raise ValueError("Choose the .pem file you downloaded from GitHub.")
            key = key.replace("\r\n", "\n").replace("\r", "\n").strip()
            if not GITHUB_KEY.fullmatch(key):
                raise ValueError("Paste one complete key, including the BEGIN and END lines. Remove any other text.")
            made["app_id"], made["key"] = app_id.strip(), key
            return {"app_id": made["app_id"], "key_sha256": hashlib.sha256(key.encode()).hexdigest()}

        def act(body, _vault=None):
            return github_app_remove() if body.get("delete") else github_app_file(made["app_id"], made["key"])

        return self.ui_command("github-app", read, act, outside=lambda _body: google_vault_ask())

    def ui_agent_messages(self, query):
        """GET /ui/agent-messages (16.2): the messages that one agent sent or got, oldest first, at most 200: after
        `after` (default 0), or the newest `limit` below `before` or of all (owner API 1.292, page_rows). Not in
        /ui/state. Without the words that its chat puts into a task of its own (own_task_message): the owner's apps
        draw one conversation for each other agent, and these have none."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        name = query.get("agent")
        if not isinstance(name, str) or not AGENT_NAME.match(name):
            return self.json(400, {"error": "Enter an agent’s name."})
        try:
            words = page_words(query)
        except ValueError:
            return self.json(400, {"error": PAGE_REFUSED})
        rows, more = page_rows("SELECT * FROM agent_messages WHERE (sender=? OR recipient=?) AND sender<>recipient",
                               (name, name), words)
        return self.json(200, scrub({"db": generation, "messages": [agent_message_view(m) for m in rows],
                                     "more": more, "first": rows[0]["id"] if rows else None,
                                     "last": rows[-1]["id"] if rows else None}),
                         {"Cache-Control": "no-store"})

    def ui_outbound_again(self, item_id):
        """POST /ui/outbound/<id>/again: a new message item with the same text, for an unknown or failed one. The old
        item does not change."""
        def read(data):
            self.only(data, ())
            return {"outbound": item_id}

        def act(body):
            r = q1("SELECT * FROM chat_out WHERE id=?", (item_id,))
            if not r or r["kind"] != "message":
                raise Refusal(404, "Couldn’t find this outgoing message.")
            if r["state"] not in ("unknown", "failed"):
                raise Refusal(409, f"Message status: {r['state']}. You can only resend messages with an unknown or "
                                   "failed delivery status.")
            if r["text"] == REMOVED_WORDS:          # person_remove cleared it: its words are gone, so it goes nowhere
                raise Refusal(409, "The recipient was removed, along with the message text.")
            if r["account"] not in chat_apps():
                raise Refusal(409, f"The account {r['account']} isn’t connected to a chat app.")
            with transaction():
                t0 = now()
                # B5 piece 0w: an agent's message of a conversation goes again only after a first line of its chat
                # that the platform took, as each message of the agent (conversation_line)
                conv = DB.execute("WITH RECURSIVE back(id, again) AS (SELECT id, again_of FROM chat_out WHERE id=? "
                                  "UNION SELECT o.id, o.again_of FROM back b JOIN chat_out o ON o.id=b.again) SELECT "
                                  "c.* FROM conversation_messages m JOIN conversations c ON c.id=m.conversation WHERE "
                                  "m.who='agent' AND m.outbound IN (SELECT id FROM back) LIMIT 1",
                                  (r["id"],)).fetchone()
                person = DB.execute("SELECT * FROM people WHERE id=?", (conv["person"],)).fetchone() if conv else None
                if person is not None:
                    conversation_line(conv["agent"], person, conv, r["account"], t0, r["chat"], r["recipient"],
                                      ids=(r["recipient"], r["chat"], conv["sender"]))
                new = chat_queue("message", r["account"], t0, chat=r["chat"], recipient=r["recipient"],
                                 # an item of before owner API 1.232 names no person; its conversation does
                                 person=conv["person"] if conv else r["person"] if "person" in r.keys() else None,
                                 text=r["text"], reply_to=r["reply_to"], report=r["report"],
                                 request_id=r["request_id"], again_of=r["id"],
                                 files=r["files"],          # CHAT-APPS.md 20: the words and their files again
                                 pin=r["pin"] if "pin" in r.keys() else None)       # and a first line's pin
            n = q1("SELECT state, error FROM chat_out WHERE id=?", (new,))
            return {"outbound": {"id": new, "again_of": item_id, "state": n["state"], "error": n["error"]}}
        return self.ui_command(f"outbound/{item_id}/again", read, act)

    def ui_people(self, query):
        """GET /ui/people: the owner's own handles, the open codes, the senders that nobody knows, the roles that a
        person can be given now (people_roles), and every person that the owner added."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            t0 = now()
            result = {"db": generation,
                      "owner": {"handles": [dict(r) for r in q("SELECT app, id, alias, name, linked FROM owner_handles "
                                                               "ORDER BY linked, app, id")]},
                      "codes": [dict(r) for r in q("SELECT app, expires FROM link_codes WHERE purpose='owner' AND used IS "
                                                   "NULL AND expires>? ORDER BY app", (t0,))],
                      "ignored": [{"account": aid, "today": chat_count(aid, "ignored", t0),
                                   "last": [dict(r) for r in q("SELECT sender, name, preview, ts FROM chat_ignored WHERE "
                                                               "account=? ORDER BY id DESC", (aid,))]}
                                  for aid in sorted(chat_apps())],
                      "roles": people_roles(),
                      "people": [person_view(r, t0) for r in q("SELECT * FROM people ORDER BY id")]}
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_people_code(self):
        """POST /ui/people/codes: a one-time owner code, or a person's invite on Telegram (CHAT-APPS.md 19.4). The hub
        keeps no code; a repeat gives code null.

        Whoever sends an owner code first becomes an owner handle, with the owner's own chat. So only the owner's own
        hand makes one (outside_bind_allowed, kind owner_code): of the hands that reach this route, that is the
        Founderizer app on the owner's computer (Mac or PC), as no enrolled device (device_may) and no chat message
        reaches it. An AI session (a session's header, or the owner tools' person_code), a program, the release job's
        label and no hand get 409 owner_code_from_tool, with a REFUSED row of the hub's in the log (counted:
        hand_refused), and no code is made or kept (the Door's finding of 27 November 2026: a session that a page's
        words steer could give the owner's chat to a stranger). A person's invite takes the gate of its kind
        (telegram_invite_read: outside_bind_allowed, kind telegram_invite, UI-API.md 1.395).

        The hole that stays open: the hand is the client's own label (SECURITY.md), so this stops an AI session that
        goes through the owner tools and an honest program. A program that sends the app's label with no session
        header gets the code, and so does a session with computer use that reads it on the app's screen."""
        session = (self.headers.get("X-Fleet-Session") or "").strip() or None      # ui_command checks its form
        hand = request_hand(self.headers.get("X-Fleet-Client", "").strip(), self.request_device(),
                            None, None, session)

        def read(data):
            if data.get("purpose") == "invite":
                return telegram_invite_read(self, data)
            self.only(data, ("purpose", "app"))
            if data.get("purpose") != "owner":
                raise ValueError("Choose owner access or an invitation.")
            if data.get("app") not in CHAT_APP_NAMES:
                raise ValueError("Choose Discord, Telegram or WhatsApp.")
            if not outside_bind_allowed(hand, "owner_code"):
                # a REFUSED row of the hub's, which the board's count of refusals takes, counted (hand_refused), so
                # that a tool that tries again and again does not fill the log
                hand_refused(hand, "owner_code_from_tool", f"an owner link code for {data['app']}",
                             self.client_address[0])
                raise Refusal(409, code="owner_code_from_tool")
            return {"purpose": "owner", "app": data["app"]}

        def act(body):
            return new_invite_code(body) if body["purpose"] == "invite" else new_link_code(body["app"])
        return self.ui_command("people/codes", read, act, keep=hide_code)

    def ui_person(self):
        """POST /ui/people: the owner adds a person, changes one, or removes one. The writers of the people tables are
        the owner's routes, this one, POST /ui/people/<id>/handles and POST /ui/roles (a role's set of access too,
        Founderizer for Teams), and two proofs of the identity itself: a Telegram invite's Start (telegram_start), which
        adds its sender's handle, and a member device's own Leave (teams_person_links), which takes its Founderizer row
        away. No agent reaches them, and nothing that a person writes widens their own access. The owner tools (an AI
        session on the owner's computer) reach the owner's routes, so a bind of an outside identity there takes the
        owner's own hand (below).

        Founderizer for Teams, design 3 (3.3, 3.7): a person who gets a role (a new person, a change of `role`) gets
        the role's set whole, when it has one, before the other fields of the write (`agents`, `scopes`) are written
        on top as by hand; `role_access: true` gives a person who is there their role's set again. With no part
        (role_sets), each of these writes what it wrote before, and role_access is design 1's refusal.

        Binds (the Door's ruling of 28 November 2026, UI-API.md 1.395): a new person's chat handles bind strangers'
        accounts to a person of the fleet, so only the owner's own hand gives them (outside_bind_allowed; a
        Founderizer row binds nothing until the owner's invite, so it stays open); an AI session or a program gets 409
        handle_from_tool. A change of role that takes a person from a closed role to one with tools (role_closed), for
        a person whom a bind or an open invite holds (person_bound), is the owner's too (409 role_from_tool): else a
        tool's invite of a customer, and a role with tools after it, would give a stranger staff access. So is the
        unblock of a blocked person (409 unblock_from_tool). A removal and a block stay open to each hand, and the
        command keeps the hand (ui_controls). The limit: the hand is the client's own
        label, so a session that reads the owner key file of this Mac and sends the app's label passes these
        checks (outside_bind_allowed says more)."""
        def read(data):
            self.only(data, ("id", "name", "role", "agents", "note", "daily", "blocked", "delete", "handles", "scopes",
                             "role_access"))
            pid = data.get("id")
            if pid is not None and (isinstance(pid, bool) or not isinstance(pid, int) or pid < 1):
                raise ValueError("Choose someone from the People page.")
            if data.get("delete") is not None:
                if data["delete"] is not True or pid is None or set(data) - {"request_id", "db", "id", "delete"}:
                    raise ValueError("a removal is id and delete: true, and nothing else")
                return {"id": pid, "delete": True}
            body = {"id": pid} if pid is not None else {}
            new = pid is None
            if new or "name" in data:
                body["name"] = person_name_value(data.get("name"))
            if new or "role" in data:
                body["role"] = person_role_value(data.get("role"))
            if new or "agents" in data:
                sets = role_sets() if new and "agents" not in data else None
                set_agents = None
                if sets is not None:
                    try:
                        set_agents = sets.role_agents(body["role"])
                    except Exception:   # a fault of the part: a role with no set, so the write needs agents and
                        role_sets_fault("role_agents")      # writes nothing without them (least access)
                if set_agents is None:     # a role's set gives a new person's agents
                    body["agents"] = person_agent_names(data.get("agents"))
            if "note" in data:
                body["note"] = person_note_value(data["note"])
            if "daily" in data:
                body["daily"] = person_daily_value(data["daily"])
            if "blocked" in data:
                if not isinstance(data["blocked"], bool):
                    raise ValueError("Choose whether to block access.")
                body["blocked"] = data["blocked"]
            if "handles" in data:
                if not new:
                    raise ValueError("a handle of a person who is already there goes to POST /ui/people/<id>/handles")
                body["handles"] = person_handle_list(data["handles"])
                hand = self.owner_hand()
                if any(h["app"] != BUILT_IN_APP for h in body["handles"]) and \
                        not outside_bind_allowed(hand, "handle"):
                    hand_refused(hand, "handle_from_tool", "a new person's chat handles", self.client_address[0])
                    raise Refusal(409, code="handle_from_tool")
            if "scopes" in data:        # person access plan, sections 2 and 6
                if new:
                    raise ValueError("a person's access with an agent is set once they are there: send scopes with "
                                     "their id")
                body["scopes"] = person_scope_body(data["scopes"])
            if "role_access" in data:   # Founderizer for Teams, design 3: their role's set again, whole
                if data["role_access"] is not True or new or "agents" in data or "scopes" in data:
                    raise ValueError("role_access is true, for a person who is there, with no agents and no scopes")
                teams_part("role_sets", need=True)
                body["role_access"] = True
            return body

        def act(body):
            t0 = now()
            if body.get("delete"):
                return person_remove(body["id"], t0)
            if "id" not in body:        # a new person: person_add_rows checks each value again, under this lock
                with transaction():
                    added = person_add_rows(body["name"], body["role"], body.get("handles", []), t0,
                                            note=body.get("note"), daily=body.get("daily"), agents=body.get("agents"))
                person_scope_done(*added)
                return {"person": person_view(q1("SELECT * FROM people WHERE id=?", (added[0]["id"],)), t0)}
            # Founderizer for Teams, design 3: the part for the field role_access (design 1's refusal while it is not
            # there), and for the event of a person who gets a role (role_sets(): None while Teams is off)
            need = teams_part("role_sets", need=True) if body.get("role_access") else None
            sets = role_sets()
            if "agents" in body:
                try:
                    # Again, under the lock that writes them: `read` looked the names up before this command waited
                    # for the lock, and a delete or a rename can have come first. The person got an agent of a name
                    # that nobody had, for the next agent of that name.
                    person_agent_names(body["agents"])
                except ValueError as e:
                    raise Refusal(400, str(e)) from None
            p = q1("SELECT * FROM people WHERE id=?", (body["id"],))
            if not p:
                raise Refusal(404, code="no_such_person")
            if "role" in body and not outside_bind_allowed(CALL.hand, "role_tools", person=p,
                                                          after=dict(p, role=body["role"])):
                hand_refused(CALL.hand, "role_from_tool", f"a role with tools for P-{p['id']}", self.client_address[0])
                raise Refusal(409, code="role_from_tool")
            if body.get("blocked") is False and p["blocked"] is not None and \
                    not outside_bind_allowed(CALL.hand, "unblock"):
                hand_refused(CALL.hand, "unblock_from_tool", f"an unblock of P-{p['id']}", self.client_address[0])
                raise Refusal(409, code="unblock_from_tool")
            changed = sorted(set(body) - {"id"})
            raises = any(k in body for k in ("role", "daily", "agents", "role_access", "scopes")) or body.get("blocked") is False
            done = ([], [], [])
            with transaction():
                before = licence_before() if raises else None
                # P2 piece 2: the mail choices as they were, for the agents that the whole save keeps (a role's set
                # and the owner's ticks write the list one after the other, and each write drops what it leaves out)
                kept = DB.execute("SELECT * FROM mail_choices WHERE person=?", (p["id"],)).fetchall()
                for field in ("name", "role", "note", "daily"):
                    if field in body:
                        DB.execute(f"UPDATE people SET {field}=? WHERE id=?", (body[field], p["id"]))
                if "role" in body and conversation_mode(p) != conversation_mode(
                        DB.execute("SELECT * FROM people WHERE id=?", (p["id"],)).fetchone()):
                    conversation_sessions_end(t0, "their role changed", person=p["id"])     # lane L2
                # Founderizer for Teams, design 3: the set of the role that the person gets now, whole, or of their
                # role again (role_access); the other fields of this write go on top of it, as the owner's hand
                if need is not None or sets is not None and body.get("role", p["role"]) != p["role"]:
                    person = DB.execute("SELECT * FROM people WHERE id=?", (p["id"],)).fetchone()
                    done = need.apply(person, t0, must=True) if need is not None else sets.apply(person, t0)
                if "blocked" in body:
                    DB.execute("UPDATE people SET blocked=? WHERE id=?", (t0 if body["blocked"] else None, p["id"]))
                    if body["blocked"]:         # L3 (AUTONOMY.md P3): blocking a person ends their standing items
                        standing_person_rows(p["id"], f"{p['name']} is blocked", t0)
                        conversation_sessions_end(t0, f"{p['name']} is blocked", person=p["id"])
                if "agents" in body:
                    person_agents_rows(p, body["agents"], t0)
                if "scopes" in body:        # person access plan, sections 2 and 7
                    done = tuple(one + more for one, more in zip(done, person_scope_rows(p, body["scopes"], t0)))
                mail_kept_rows(p["id"], kept)
                if raises:
                    licence_room(before)        # Gap 1 / D147: role/unblock/daily/agent raise refused past cap
            # after the commit, as person_remove ends a removed person's work: the open work that a newly narrowed
            # conversation opened before its list, and the tokens that the hub kept for the changed conversations
            person_scope_done(p, *done)
            log("owner", f"changed P-{p['id']}: {', '.join(changed) or 'nothing'}")
            return {"person": person_view(q1("SELECT * FROM people WHERE id=?", (p["id"],)), t0), "changed": changed}
        return self.ui_command("people", read, act, keep=removed_receipt)

    def ui_person_handles(self, pid):
        """POST /ui/people/<id>/handles: the owner adds one chat handle to a person, or removes one. A handle belongs
        to one person only, and never to the owner."""
        def read(data):
            self.only(data, ("app", "handle", "name", "delete"))
            if data.get("delete") is True and data.get("app") not in CHAT_APP_NAMES:
                # a delete takes the app of a row that exists (Teams design 4, S6): the People page lists each row of
                # a person, also of an app that is no chat app of the hub, so the owner can remove each one. act finds
                # the row under the lock; read reads no row, so that a repeat of the command reads the same body.
                return {"app": data.get("app"), "handle": data.get("handle"), "name": None, "delete": True,
                        "person": pid}
            body = person_handle_fields(data)
            if data.get("delete") is not None:
                if data["delete"] is not True:
                    raise ValueError("Confirm that you want to delete this item.")
                body["delete"] = True
            # UI-API.md 1.395: a handle binds a stranger's account to the person, so only the owner's own hand adds
            # one (a Founderizer row binds nothing until the owner's invite); a removal stays open to each hand
            hand = self.owner_hand()
            if not body.get("delete") and body["app"] != BUILT_IN_APP and not outside_bind_allowed(hand, "handle"):
                hand_refused(hand, "handle_from_tool", f"a chat handle for P-{pid}", self.client_address[0])
                raise Refusal(409, code="handle_from_tool")
            return dict(body, person=pid)

        def act(body):
            if body.get("delete") and body["app"] not in CHAT_APP_NAMES and not (
                    isinstance(body["app"], str) and isinstance(body["handle"], str) and
                    q1("SELECT 1 FROM person_handles WHERE app=? AND handle=? AND person=?",
                       (body["app"], body["handle"], pid))):
                raise Refusal(400, PERSON_HANDLE_APPS)      # no such row: the words that read gave it before
            p = q1("SELECT * FROM people WHERE id=?", (pid,))
            if not p:
                raise Refusal(404, code="no_such_person")
            t0 = now()
            if body.get("delete"):
                if not q1("SELECT 1 FROM person_handles WHERE app=? AND handle=? AND person=?",
                          (body["app"], body["handle"], pid)):
                    raise Refusal(404, "This person doesn't have that username.")
                with transaction():
                    if body["app"] == BUILT_IN_APP:         # D24: its link's rows, also with no Teams file
                        links = teams_part("person_links")  # Teams design 4, S8: the part ends the link first
                        if links:
                            links.link_rows(body["handle"], pid, t0)
                        links_gone_rows(link=body["handle"])
                    handle_moved_rows(body["app"], body["handle"], pid, t0, given=False)
                    DB.execute("DELETE FROM person_handles WHERE app=? AND handle=?", (body["app"], body["handle"]))
                    chat_pair_gone_rows()
                # "from", and never "of" as an older hub wrote it: settle_handles_gone reads that one's lines only
                log("owner", f"removed a {CHAT_APP_NAMES.get(body['app'], body['app'])} handle from P-{pid}")
                return {"person": person_view(p, t0), "deleted": True}
            person_handle_free(body, pid)
            if q1("SELECT COUNT(*) n FROM person_handles WHERE person=?", (pid,))["n"] >= PERSON_HANDLES_MAX:
                raise Refusal(409, code="person_handles_most", names={"most": PERSON_HANDLES_MAX})
            if body["app"] == BUILT_IN_APP:         # Teams design 4, S6: the part makes the row's link, in one write
                links = teams_part("person_links", need=True)
                with transaction():
                    before = licence_before()
                    body = dict(body, **links.handle(body, pid, t0))
                    DB.execute("INSERT INTO person_handles(app,handle,person,name,added) VALUES(?,?,?,?,?)",
                               (body["app"], body["handle"], pid, body["name"], t0))
                    conversation_notice_again(t0, pid, body["app"], body["handle"])   # its chat starts over (B5 0w)
                    licence_room(before)
            else:
                with transaction():
                    before = licence_before()
                    DB.execute("INSERT INTO person_handles(app,handle,person,name,added) VALUES(?,?,?,?,?)",
                               (body["app"], body["handle"], pid, body["name"], t0))
                    handle_moved_rows(body["app"], body["handle"], pid, t0, given=True)
                    conversation_notice_again(t0, pid, body["app"], body["handle"])
                    licence_room(before)            # Gap 1 / D147: a first chat handle past the licences is refused
            log("owner", f"gave P-{pid} a {CHAT_APP_NAMES.get(body['app'], body['app'])} handle")
            return {"person": person_view(p, t0)}
        return self.ui_command(f"people/{pid}/handles", read, act)

    def ui_roles(self, query):
        """GET /ui/roles: every role of the roles table (plan P1). The table is the owner's to write before contacts.v2
        is on too: the people hold its roles only after the switch."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        return self.json(200, scrub({"db": generation, "roles": role_list()}), {"Cache-Control": "no-store"})

    def ui_role(self):
        """POST /ui/roles: the owner adds a role, changes one, renames one or deletes one (plan P1). A name that is not
        there is a new role; the fields of a change that are not in the body stay as they are. A rename takes the
        people who hold the role with it, its set of access and its join codes; a delete takes its set, and each of
        its join codes ends and keeps role NULL (the join wire, build design (a), section 8: the Teams part's sweep
        then ends their asks, and no ask of such a code can join a new role of the same name).

        Founderizer for Teams, design 3 (3.3, 3.7): `access` is the role's set, {agent: null | {resource: level}}, {}
        or null, which only the part role_sets checks and writes, into the records of each person who holds the role
        (applied: how many changed). With no part it is design 1's refusal, and each other field is as before."""
        def read(data):
            self.only(data, ("name", "prompt", "tools", "daily", "rename", "delete", "access"))
            for field in ("name", "rename"):
                value = data.get(field)
                if (field == "name" or field in data) and not (isinstance(value, str) and ROLE_NAME.fullmatch(value)):
                    raise ValueError(f"{field} must start with a letter and contain 2 to 31 characters. Use only "
                                     "lowercase letters a–z, numbers 0–9 and hyphens.")
            name = data["name"]
            if data.get("delete") is not None:
                if data["delete"] is not True or set(data) - {"request_id", "db", "name", "delete"}:
                    raise ValueError("a removal is name and delete: true, and nothing else")
                return {"name": name, "delete": True}
            body = {"name": name}
            if data.get("rename", name) != name:
                body["rename"] = data["rename"]
            if "prompt" in data:
                body["prompt"] = goal_text(data["prompt"], "prompt", ROLE_PROMPT_MAX)
            if "tools" in data:
                if not isinstance(data["tools"], bool):
                    raise ValueError("Choose whether to enable tools.")
                body["tools"] = data["tools"]
            if "daily" in data:
                daily = data["daily"]
                if daily is not None and (isinstance(daily, bool) or not isinstance(daily, int) or
                                          not 0 <= daily <= PERSON_DAILY_MAX):
                    raise ValueError(f"Set a daily limit of 0 to {PERSON_DAILY_MAX} messages, or leave it blank for no "
                                     "limit.")
                body["daily"] = daily
            if "access" in data:        # Founderizer for Teams, design 3: the part checks the set, or design 1 refuses
                body["access"] = teams_part("role_sets", need=True).access_body(data["access"])
            if len(body) == 1:
                raise ValueError("Change the instructions, tools, daily limit or name, or choose Delete.")
            return body

        def act(body):
            t0, name = now(), body["name"]
            old = q1("SELECT * FROM roles WHERE name=?", (name,))
            if body.get("delete"):
                if not old:
                    raise Refusal(404, "Couldn’t find this role.")
                held = q1("SELECT COUNT(*) n FROM people WHERE role=?", (name,))["n"]
                if held:
                    raise Refusal(409, f'{held} {"person has" if held == 1 else "people have"} the role {name}. '
                                       f'Assign a different role first.')
                with transaction():
                    DB.execute("DELETE FROM roles WHERE name=?", (name,))
                    DB.execute("DELETE FROM role_sets WHERE role=?", (name,))     # its set, with or without Teams
                    # the join wire's codes of the role, with or without Teams: each one ends, and keeps no role, so
                    # that no ask of it can join a new role of the same name (an ask of a code that ended by time
                    # runs on, and the let-in refuses a role's code whose role is not in roles)
                    DB.execute("UPDATE invite_codes SET state='ended', role=NULL WHERE role=? AND kind='role'", (name,))
                log("owner", f"deleted the role {name}")
                return {"role": {"name": name}, "deleted": True}
            # Founderizer for Teams, design 3: the set again under the lock that writes it, as ui_person checks its
            # agents two times: an agent or a grant can have gone while this command waited
            sets = teams_part("role_sets", need=True) if "access" in body else None
            try:
                access = sets.access_body(body["access"]) if sets is not None else None
            except ValueError as e:
                raise Refusal(400, str(e)) from None
            new = body.get("rename", name)
            if not old and new != name:
                raise Refusal(404, "Couldn’t find this role.")
            if not old and ("prompt" not in body or "tools" not in body):
                raise Refusal(400, "Add instructions and tools for the new role.")
            if not old and q1("SELECT COUNT(*) n FROM roles")["n"] >= ROLES_MAX:
                raise Refusal(409, f"Your team already has {ROLES_MAX} roles.")
            if new != name and q1("SELECT 1 FROM roles WHERE name=?", (new,)):
                raise Refusal(409, f"A role named {new} already exists.")
            role = {"prompt": old["prompt"], "tools": bool(old["tools"]), "daily": old["daily"]} if old else \
                {"daily": None}
            role.update({k: v for k, v in body.items() if k in ("prompt", "tools", "daily")})
            if role["tools"] and "tools" in body and "daily" not in body:
                role["daily"] = None            # turning tools on: staff have no daily limit
            if role["tools"] and role["daily"] is not None:
                raise Refusal(400, "a role with tools has no daily limit: daily must be null")
            changed = sorted([k for k in ("prompt", "tools", "daily") if not old or
                              role[k] != (bool(old[k]) if k == "tools" else old[k])] + (["name"] if new != name else []))
            wrote = {"changed": False, "people": []}
            # The Door's ruling of 28 November 2026 (UI-API.md 1.395): a change that takes a person whom a bind or an
            # open invite holds from a closed role to one with tools is the owner's own hand's. The writes below say
            # what each person reads after them, so they run, and a widening rolls them back (RoleWidens).
            held = [(p, role_closed(p)) for p in read_rows("SELECT * FROM people")]     # each read before the write
            raises = bool(role["tools"]) or "daily" in body or sets is not None or new != name
            try:
                with transaction():
                    before = licence_before() if raises else None
                    if not old:
                        DB.execute("INSERT INTO roles(name,prompt,tools,daily,created,updated) VALUES(?,?,?,?,?,?)",
                                   (name, role["prompt"], int(role["tools"]), role["daily"], t0, t0))
                    elif changed:
                        DB.execute("UPDATE roles SET name=?, prompt=?, tools=?, daily=?, updated=? WHERE name=?",
                                   (new, role["prompt"], int(role["tools"]), role["daily"], t0, name))
                    if new != name:             # a rename keeps the people who hold the role, and its set of access
                        DB.execute("UPDATE people SET role=? WHERE role=?", (new, name))
                        DB.execute("UPDATE role_sets SET role=? WHERE role=?", (new, name))
                        DB.execute("UPDATE invite_codes SET role=? WHERE role=? AND kind='role'",
                                   (new, name))     # join codes
                    # UI-API.md 1.395: no person whom a bind or an open invite holds gets a role that is not closed here
                    # (a rename to deputy too), but by the owner's own hand (role_from_tool)
                    if not all(outside_bind_allowed(CALL.hand, "role_tools", person=p, closed=was,
                                                    after=read_row("SELECT * FROM people WHERE id=?", (p["id"],)))
                               for p, was in held):
                        raise RoleWidens()
                    if old and "tools" in changed and contacts_v2():
                        conversation_sessions_end(t0, "their role's tools changed", role=new)     # lane L2
                    if sets is not None:        # the set under the role's name of now, into its people's records
                        wrote = sets.set_write(new, access, t0)
                        if wrote["changed"]:
                            changed = sorted(changed + ["access"])
                    log_row("owner", f"added the role {name}" if not old else
                            f"changed the role {name}{' to ' + new if new != name else ''}: "
                            f"{', '.join(changed) or 'nothing'}")
                    if raises:
                        licence_room(before)        # Gap 1 / D147: turning tools on or widening role set past cap
            except RoleWidens:
                hand_refused(CALL.hand, "role_from_tool", f"a change of the role {name} that gives tools to a person "
                                                          f"whom a bind or an invite holds", self.client_address[0])
                raise Refusal(409, code="role_from_tool") from None
            for done in wrote["people"]:        # after the commit, as POST /ui/people does for each changed person
                person_scope_done(*done)
            # as POST /ui/people answers: the role, and what a change changed; and with access, how many people it
            # changed
            return dict({"role": role_view(role_row(new))}, **({"changed": changed} if old else {}),
                        **({"applied": {"people": len(wrote["people"])}} if sets is not None else {}))
        return self.ui_command("roles", read, act)

    def ui_settings(self, query):
        """GET /ui/settings: every fleet setting of AUTONOMY.md section 4 that this hub knows (SETTINGS), with its
        value now, its default, whether the owner set it, and what it does."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        return self.json(200, {"db": generation, "settings": settings_view(), "runtime_facts": runtime_facts_view(),
                               "models": model_choices()},          # owner feature default_models
                         {"Cache-Control": "no-store"})

    def ui_settings_save(self):
        """POST /ui/settings: the owner's own value of one setting or more, or null for its default."""
        def read(data):
            self.only(data, ("settings", "runtime_facts", "only_unset"))
            if not isinstance(data.get("only_unset", False), bool):
                raise ValueError("only_unset is true or false")
            changes = data.get("settings", {})
            if not isinstance(changes, dict) or not changes and "runtime_facts" not in data:
                raise ValueError("Change at least one setting or restore its default value.")
            for key, value in changes.items():
                if key not in SETTINGS:
                    raise ValueError(f"There’s no setting named “{key[:60]!r}”. Available settings: "
                                     f"{', '.join(SETTINGS)}.")
                if value is not None:
                    try:
                        changes[key] = SETTINGS[key][1](value)
                    except ValueError as e:
                        raise ValueError(f"{key}: {e}") from None
            facts = runtime_facts_changes(data["runtime_facts"]) if "runtime_facts" in data else {}
            return {"settings": changes, "runtime_facts": facts, "only_unset": data.get("only_unset", False)}
        def act(body):
            if "contacts.v2" in body["settings"]:       # the seat count and its commit in one hold (licence_room),
                with kit_lock():                        # in the turn of the hub's writes (KIT)
                    return save_settings(body["settings"], body["runtime_facts"], body["only_unset"])
            return save_settings(body["settings"], body["runtime_facts"], body["only_unset"])
        return self.ui_command("settings", read, act, unlocked=True)

    def ui_conversations(self, query):
        """GET /ui/conversations: every conversation between an agent and a person, newest first. agent= and person=
        narrow it. The text of the newest message is there; the whole conversation has its own route."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        where, args = [], []
        if query.get("agent"):
            where, args = where + ["agent=?"], args + [query["agent"]]
        if query.get("person"):
            if not str(query["person"]).isdigit():
                return self.json(400, {"error": "Enter the person’s number."})
            where, args = where + ["person=?"], args + [int(query["person"])]
        rows = q("SELECT * FROM conversations" + (" WHERE " + " AND ".join(where) if where else "") +
                 " ORDER BY last DESC LIMIT 200", tuple(args))
        return self.json(200, scrub({"db": generation, "conversations": [conversation_view(c) for c in rows]}),
                         {"Cache-Control": "no-store"})

    def ui_conversation(self, cid, query):
        """GET /ui/conversations/<id>: the whole conversation, oldest first, at most 200 at a time, after `after`
        (default 0) or the newest `limit` below `before` or of all (owner API 1.292, page_rows): what the person
        wrote, what the agent answered and how it was delivered, what the agent asked the owner, and what the owner
        answered. This is the record of requirement 2."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            words = page_words(query)
        except ValueError:
            return self.json(400, {"error": PAGE_REFUSED})
        c = q1("SELECT * FROM conversations WHERE id=?", (cid,))
        if not c:
            return self.json(404, {"error": "Couldn’t find this conversation."})
        # W1 piece 2: no hub line of a press of an own_work act, which is for the agent's window (OWN_WORK_NOT_LINE)
        rows, more = page_rows(f"SELECT * FROM conversation_messages WHERE conversation=? AND {OWN_WORK_NOT_LINE}",
                               (cid,), words)
        # CHAT-APPS.md 20: an agent's files of a line; 8.1: a person's files of their line
        files = carried_files("cm", [r["id"] for r in rows])
        # `more` only: the head's `last` is the time of the conversation's newest message (owner API 1.292)
        return self.json(200, scrub(dict(conversation_view(c, last=False), db=generation, more=more,
                                         items=[dict(conversation_message_view(r), attachments=files.get(r["id"], []))
                                                for r in rows])),
                         {"Cache-Control": "no-store"})

    def ui_conversation_control(self, cid):
        """POST /ui/conversations/<id>: the owner pauses a conversation or lets it run again. A paused conversation
        keeps every message that arrives, and no agent answers it."""
        def read(data):
            self.only(data, ("action",))
            if data.get("action") not in ("pause", "resume"):
                raise ValueError("action must be pause or resume")
            return {"conversation": cid, "action": data["action"]}

        def act(body):
            c = q1("SELECT * FROM conversations WHERE id=?", (cid,))
            if not c:
                raise Refusal(404, "Couldn’t find this conversation.")
            state = "paused" if body["action"] == "pause" else "open"
            q("UPDATE conversations SET state=? WHERE id=?", (state, cid))
            log("owner", f"{body['action']}d C-{cid}")
            return {"conversation": conversation_view(q1("SELECT * FROM conversations WHERE id=?", (cid,)))}
        return self.ui_command(f"conversations/{cid}", read, act)

    def ui_people_handle(self):
        """POST /ui/people/handles: remove one owner handle."""
        def read(data):
            self.only(data, ("app", "id", "delete"))
            if data.get("app") not in CHAT_APP_NAMES:
                raise ValueError("Choose Discord, Telegram or WhatsApp.")
            if not isinstance(data.get("id"), str) or not 1 <= len(data["id"]) <= 200:
                raise ValueError("Choose a saved username.")
            if data.get("delete") is not True:
                raise ValueError("In this version, you can only remove the owner’s usernames.")
            return {"app": data["app"], "id": data["id"], "delete": True}

        def act(body):
            if not q1("SELECT 1 FROM owner_handles WHERE app=? AND id=?", (body["app"], body["id"])):
                raise Refusal(404, "Couldn’t find this username for the owner.")
            with transaction():
                before = licence_before()
                DB.execute("DELETE FROM owner_handles WHERE app=? AND id=?", (body["app"], body["id"]))
                # Gap 1 / D147: removing an owner handle can re-enable a person's matching handle
                licence_room(before)
            log("owner", f"removed an owner handle of {CHAT_APP_NAMES[body['app']]}")
            return {"app": body["app"], "id": body["id"], "deleted": True}
        return self.ui_command("people/handles", read, act)

    def ui_artifacts(self, task_id, query, binary=False):
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        if not re.fullmatch(r"[1-9][0-9]*", task_id):
            return self.json(400, {"error": "Choose a valid task."})
        task = q1("SELECT * FROM tasks WHERE id=?", (int(task_id),))
        if not task:
            return self.json(404, refusal_words.answer("no_such_task"))
        try:
            artifacts = task_artifacts(task)
        except ArtifactError as e:
            return self.json(e.status, refusal_body(e))
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if not binary:
            return self.json(200, dict(db=generation, task=task["id"], artifacts=[
                {k: v for k, v in a.items() if k != "content"} for a in artifacts]), headers)
        item = next((a for a in artifacts if a["path"] == query.get("path")), None)
        if not item:
            return self.json(404, {"error": "Founderizer couldn’t verify which task this result belongs to."})
        if item["commit"] != query.get("commit"):
            return self.json(409, {"error": "This result has changed. Refresh the results list."})
        headers.update({"X-Fleet-DB": generation, "X-Fleet-Task": str(task["id"]),
                        "X-Fleet-Commit": item["commit"]})
        return self.send(200, item["content"], item["mime"], headers)

    def desktop_task(self, task_id, generation, attempt, agent=None):
        tid = parse_task(task_id)
        task = q1("SELECT * FROM tasks WHERE id=?", (tid,))
        if not task:
            raise ToolError("No such task.")
        key = (generation, tid, task["attempt"])
        try:
            fence(agent or task["owner"], tid, (generation, tref(tid), attempt))
        except ToolError as e:
            if str(e) != REMOVED_STOP:
                raise
            DESKTOP.drop(key)       # a task of a removed person's conversation: its view ends as any ended task's
            raise ToolError("Desktop viewing is stopped for this task.") from None
        owner = agents().get(task["owner"]) or {}
        # A browser task shows the screen of a Mac, or of an agent with the Screen box. On a Linux server (build plan
        # 04, S7) it shows the agent's own screen, where its helper would start its browser there now: the same rule
        # as a new browser task's (browser_refusal), without the places.
        #
        # **A server's reading that says "not ready" stops the frames, and it does not end the worker's publisher**
        # (DesktopWaits). A reading changes at each report of the server (the live proof of its port rule can fail
        # at one and hold at the next), and a publisher that got a 409 starts again only when a line goes into its
        # task's window (Helper.sweep_desktop): the view of that attempt stayed empty after the server was ready
        # again. What the agent's own entry says (its Shell box, its runtime) is no reading, and it refuses as before.
        # The owner's view gets the answer of a view that waits for its first frame, so that it shows frames again
        # at the next reading. The readiness is kept DESKTOP_READY_KEEP seconds for each agent: the worker asks
        # twice a second, and each look parses the server's whole reading under the hub's lock.
        linux = browser_server(task["owner"])
        on_linux = task["needs"] == "browser" and bool(linux) and not lifecycle.linux_browser_refusal(owner)
        shown = "screen" in owner.get("can", []) or server_kind_of(TEAM, owner.get("machine")) == "mac"
        waits = False
        if on_linux and not shown:
            kept = DESKTOP_READY.get(task["owner"])
            if not kept or kept[0] != linux or not 0 <= now() - kept[1] < DESKTOP_READY_KEEP:
                kept = DESKTOP_READY[task["owner"]] = (linux, now(), not browser_not_ready(task["owner"], linux))
            waits = not kept[2]
        browser = task["needs"] == "browser" and (shown or on_linux and not waits)
        ended = task["state"] in TERMINAL or active_hold(tid)
        if (task["needs"] != "screen" and not browser) or ended:
            DESKTOP.drop(key)
            if waits and not shown and not ended:
                raise DesktopWaits("Desktop viewing is stopped for this task.")
            raise ToolError("Desktop viewing is stopped for this task.")
        return task, key

    def ui_desktop(self, task_id, query):
        """GET /ui/tasks/<id>/desktop: the frame of a task's screen, which the owner's app reads each second while the
        owner watches. The answer is made under the lock and sent after it.

        A frame is a JPEG of up to 1 MiB in base64, and the write of an answer ends only when the kernel has room for
        all of its bytes, which it gets at the pace of the reader. Until 10 November 2026 that write was inside the
        lock, so every other caller of the hub (the helpers, the agents' tools, the tick) waited for one reader's
        transfer. Measured that day on Linux with a round trip of 60 ms, as the owner's Mac has: a caller that came
        during a read waited up to 0.18 s for a frame of 100 KB, and up to 0.34 s for one of 1 MiB. The hub sets no
        time-out on its sockets, so a reader that stopped reading held the lock until its connection ended. The frame
        that the answer carries is the one that the hub held when it checked the task, in the same hold of the lock:
        a text that nothing changes, so a newer frame of the worker does not touch it.

        Outside the lock the answer also goes compressed to a client that asks (json). 11 screenshots from task
        outputs, encoded again at the worker's settings (JPEG quality 0.6, at most 1,280 pixels wide: 23 to 126 KB),
        became 58% of their size together, in less than 3 ms each on an M4 Max. On that path a read of one took
        0.18 s where it took 0.24 s, at the mean: one or two round trips less for 9 of the 11."""
        if not self.ui_allowed():
            return
        try:
            with LOCK:
                try:
                    task, key = self.desktop_task("T-" + task_id, query.get("db"), query.get("attempt"))
                    answer = dict(db=key[0], task=task["id"], attempt=task["attempt"], **DESKTOP.view(key, now()))
                except DesktopWaits:        # its Linux server reads "not ready" now: the view waits, with no lease
                    answer = dict(db=query.get("db"), task=int(task_id), attempt=int(query.get("attempt")),
                                  status="waiting", image=None, captured_at=None)
        except ToolError as e:
            return self.json(409, refusal_body(e))
        return self.json(200, answer, {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    def ui_blob(self, sha, query):
        """GET /ui/blobs/<sha256>?db=<generation> (R15): one blob of the hub's store that a row names (an owner's
        knowledge file or a task's delivered file), for the owner's computer."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        if not (isinstance(sha, str) and BLOB_SHA.fullmatch(sha)) or sha not in blobs_named():
            return self.json(404, {"error": "Couldn’t find this saved file."})
        return self.blob_out(sha, "Couldn’t find this saved file.")

    def ui_need_takeover(self, need_id):
        """POST /ui/needs/<id>/takeover (owner feature takeover_linux, build plan 04 S6): his press of Take over on a
        Linux agent's item. The answer {agent, server, port, password}: the agent's screen-sharing port on its server
        and the one-time password of that sharing, which the app puts in Screen Sharing's address and keeps nowhere.
        No record is kept of it, and a repeat is a new press with a new password. It waits for the agent's helper with
        LOCK free (takeover_open)."""
        if not self.ui_allowed():
            return
        # The owner's Mac only, which opens the tunnel: here, and not only in device_may, which reads the path as it
        # came, where the router reads /ui/needs//12/takeover and /ui/needs/12/%74akeover as this route too
        if self.ui_device is not None:      # the device that ui_allowed checked, before device_allowed's wait
            return self.json(403, {"error": "Open the agent’s screen from the owner’s Mac."})
        if len(self.body()) > 4096:
            return self.json(413, {"error": "There’s too much to send at once. Try sending less at a time."})
        data = self.form()
        if not isinstance(data, dict) or set(data) - {"db"}:
            return self.json(400, {"error": "This request takes only the workspace ID (db)."})
        if data.get("db") is not None and data["db"] != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            return self.json(200, takeover_open(need_id))
        except Refusal as e:
            return self.json(e.status, refusal_body(e))

    def ui_cloud_certs(self, query):
        """GET /ui/cloud/certs (owner computer only): list registered cloud mTLS device certificates."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        ts = now()
        rows = q("SELECT tbs_sha256, device, role, cn, not_after, created, revoked_at "
                 "FROM cloud_device_certs ORDER BY created DESC")
        certs = [
            dict(r, active=r["revoked_at"] is None and float(r["not_after"]) > ts)
            for r in rows
        ]
        return self.json(200, {"certs": certs}, {"Cache-Control": "no-store"})

    def ui_cloud_cert_enroll(self):
        """POST /ui/cloud/certs/enroll (owner computer only): sign a P-256 device CSR and register it. A certificate
        links a device to the owner, so only the owner's own hand makes one (owners_own_hand, C2b-M4): never an AI
        session with the owner tools, nor a program.

        B4: role=owner takes an optional `owner_binding` {statement, signature}: the owner key's signed binding of the
        CSR's key (cloud_recovery.owner_cert_binding), checked against the central vault's owner keys of now, before
        anything is signed. The certificate is then bound to that key (owner_key_sha256), so root's recovery may keep
        it for that key; with no binding it is bound to none, as before, and no recovery keeps it."""
        if not self.ui_allowed():
            return
        try:
            owners_own_hand(self, OWNER_DEVICE_HAND, "POST /ui/cloud/certs/enroll")
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        if not CFG.get("cloud_ca_dir"):
            return self.json(503, {"error": "Founderizer isn’t set up for cloud connections yet."})
        try:
            data = json.loads((self.body() or b"{}").decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self.json(400, {"error": "Founderizer couldn’t read the information you sent. Try again."})
        if not isinstance(data, dict):
            return self.json(400, {"error": "Founderizer couldn’t read the information you sent. Try again."})
        if data.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        role = data.get("role")
        device = data.get("device")
        cn = data.get("cn")
        csr_pem = data.get("csr_pem")
        days = data.get("days", 90)
        if role == "owner":
            if device != "owner":
                return self.json(400, {"error": "owner role certificate must use device='owner'"})
        elif role == "device":
            if not isinstance(device, str) or device not in owner_devices():
                return self.json(400, {"error": "Choose a device registered to the owner."})
        else:
            return self.json(400, {"error": "Choose Owner or Device."})
        binding, bound = data.get("owner_binding"), None
        if binding is not None:
            if role != "owner":
                return self.json(400, {"error": "owner_binding is for an owner certificate (role=owner) only",
                                       "code": "owner_binding_refused"})
            if not isinstance(binding, dict) or set(binding) != {"statement", "signature"}:
                return self.json(400, {"error": "owner_binding is {statement, signature}", "code": "owner_binding_refused"})
            try:
                spki = cloud_hub.csr_spki_sha256(csr_pem)
            except ValueError as e:
                return self.json(400, refusal_words.refusal_body(e))
            keys = cloud_central_owner_keys()
            if keys is None:
                return self.json(503, {"error": "the owner keys cannot be read now, so the binding is not checked: "
                                                "send it again", "code": "owner_keys_unread"})
            try:
                bound = cloud_recovery.owner_cert_binding(binding["statement"], binding["signature"], fleet=fleet_id(),
                                                          spki_sha256=spki, owner_keys=keys, now=int(now()))
            except cloud_recovery.Unchecked as e:
                return self.json(503, dict(refusal_words.refusal_body(e), code="signature_unchecked"))
            except cloud_recovery.Refused as e:
                return self.json(400, dict(refusal_words.refusal_body(e), code="owner_binding_refused"))
        before_key_sha = None
        if role == "device":
            before_key = owner_device_key(device)
            if before_key is None:
                return self.json(400, {"error": "This device needs an active access key before you can connect it to the cloud."})
            before_key_sha = before_key["sha256"]
        try:
            # Sign outside kit_lock() so OpenSSL subprocess never blocks hub.LOCK; re-verify atomically under kit_lock().
            issued = cloud_hub.issue_device_cert(
                CFG["cloud_ca_dir"], csr_pem, cn, days=days,
                log=lambda msg: log("hub", msg),
            )
            with kit_lock():
                after_key = owner_device_key(device) if role == "device" else None
                if role == "device" and (
                    device not in owner_devices()
                    or after_key is None
                    or after_key["sha256"] != before_key_sha
                ):
                    return self.json(409, {"error": "Cloud setup stopped because the device was removed or its access key changed."})
                cloud_cert_register(issued["tbs_sha256"], device, role, issued["cn"], issued["not_after"],
                                    owner_key_sha256=bound)
        except ValueError as e:
            return self.json(400, refusal_words.refusal_body(e))
        log("owner", f"enrolled cloud mTLS cert {issued['tbs_sha256'][:12]} for {role}:{device} (cn={issued['cn']})"
                     + (f", bound to the owner key {bound[:12]}" if bound else ""))
        return self.json(200, issued, {"Cache-Control": "no-store"})

    def ui_cloud_cert_revoke(self):
        """POST /ui/cloud/certs/revoke (owner computer only): revoke one cert or all certs of a device & sync revoked.txt.
        Each certificate that a revoked one renewed into goes with it (cloud_cert_descendants_revoked, C2b-S6). On a
        cloud hub a revoke that would leave no live owner certificate is refused (409 `last_owner_cert`) and changes
        nothing: the owner would have no way in but the operator's reclaim, whose bootstrap-owner.json registers the
        new owner certificate before it revokes the others."""
        if not self.ui_allowed():
            return
        try:
            data = json.loads((self.body() or b"{}").decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self.json(400, {"error": "Founderizer couldn’t read the information you sent. Try again."})
        if not isinstance(data, dict):
            return self.json(400, {"error": "Founderizer couldn’t read the information you sent. Try again."})
        if data.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        tbs, device = data.get("tbs_sha256"), data.get("device")
        if bool(tbs) == bool(device):
            return self.json(400, {"error": "provide exactly one of tbs_sha256 or device"})
        try:
            with transaction():
                ts = now()
                if tbs:
                    count = cloud_cert_revoke_tbs_rows(tbs, ts)
                else:
                    count = cloud_cert_revoke_device_rows(str(device), ts) + cloud_cert_descendants_revoked(ts)
                if count and cloud_mode() and not cloud_owner_live(ts):
                    raise Refusal(409, "This would remove the owner’s last way into the workspace. Set up a separate "
                                       "owner certificate first.", extra={"code": "last_owner_cert"})
        except ValueError as e:
            return self.json(400, refusal_words.refusal_body(e))
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        try:
            active_revoked = cloud_sync_revocations(best_effort=False)
        except (OSError, ValueError):
            return self.json(500, {"error": "revocation_sync_failed"})
        log("owner", f"revoked {count} cloud mTLS cert(s) ({tbs[:12] if tbs else device})")
        return self.json(200, {"revoked_count": count, "active_revocations": active_revoked},
                         {"Cache-Control": "no-store"})

    def cloud_form(self, fields):
        """The JSON object of a cloud route's body with these fields at most, or None after its 400."""
        try:
            data = json.loads((self.body() or b"{}").decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self.json(400, {"error": "Founderizer couldn’t read the information you sent. Try again."})
            return None
        if not isinstance(data, dict):
            self.json(400, {"error": "Founderizer couldn’t read the information you sent. Try again."})
            return None
        extra = sorted(set(data) - set(fields))
        if extra:
            self.json(400, {"error": f"unknown field {extra[0]}"})
            return None
        return data

    def ui_cloud_cert_renew(self):
        """POST /ui/cloud/certs/renew {"csr_pem", "db"?} (C-M10; the apps' CloudCertRenewer): a certificate that is
        valid now renews itself, with a new key, through the gate alone, so a phone renews with no Mac. The certificate
        alone is the caller (C2b-M5, PLAN-v2.md and C4: the renewer sends no Authorization), the owner's and a
        device's alike (cloud_renew_caller): on the cloud socket, from the gate's own user, with a gate version that
        this hub takes, its row live, and a device's of a device that the owner still has. The role, the device and the
        name come from that row, never from the body. Its checks and the cap of live certificates of its name
        (cloud_renew_refusal) go before the CSR is signed, outside LOCK, so a refused call costs no OpenSSL run; under
        LOCK they are asked again, and the new certificate is registered beside the old one with renewed_from (C2b-S6):
        the old one stays valid until its own end, so an answer that is lost costs nothing, and a revoke of either one
        ends both (cloud_cert_revoke_tbs, backlog 46 M1). 200: issue_device_cert's answer with `device` and `role`."""
        if not getattr(self, "cloud_socket", False):
            if not self.ui_allowed():
                return
            return self.json(403, {"error": "a certificate renews itself only through the cloud gate",
                                   "auth": "cloud_socket_only"})
        cert = self.cloud_renew_caller()
        if cert is None:
            return
        if not CFG.get("cloud_ca_dir"):
            return self.json(503, {"error": "Founderizer isn’t set up for cloud connections yet."})
        data = self.cloud_form(("csr_pem", "db"))
        if data is None:
            return
        if "db" in data and data["db"] != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        role, device = cert["role"], cert["device"]
        refused = cloud_renew_refusal(cert)
        if refused:
            return self.json(*refused)
        try:
            issued = cloud_hub.issue_device_cert(CFG["cloud_ca_dir"], data.get("csr_pem"), cert["cn"],
                                                 days=CLOUD_CERT_DAYS, log=lambda msg: log("hub", msg))
        except ValueError as e:
            return self.json(400, refusal_body(e))
        try:            # it takes revoked.txt's lock and then LOCK itself: nothing here may hold LOCK or KIT
            refused = cloud_renew_registered(cert, issued, device, role)
        except (OSError, ValueError):
            refused = 503, {"error": "revoked.txt cannot be read now: renew again later"}
        if refused:
            return self.json(*refused)
        log("owner" if role == "owner" else "hub",
            f"{role}:{device} renewed its cloud certificate {cert['tbs_sha256'][:12]} as {issued['tbs_sha256'][:12]}")
        return self.json(200, dict(issued, device=device, role=role), {"Cache-Control": "no-store"})

    def cloud_renew_caller(self):
        """The caller of POST /ui/cloud/certs/renew on the cloud socket, by its certificate alone (C2b-M5), or None after
        its refusal. The request came from the gate's own user (its peer uid: on a cloud hub that uid must be set), with
        a version of the gate that this hub takes, and with a certificate whose row is live, not revoked, and of a
        device that team.json still holds (_cloud_cert_lookup). No bearer key is asked for; one that is sent must be
        the owner's key for an owner certificate, or that device's key: a key that does not match is refused, never
        taken as absent."""
        if self.headers.get_all("Origin") or self.headers.get_all("Sec-Fetch-Site"):
            self.json(403, {"error": "Open Founderizer to do this. This action isn’t available in a web browser."})
            return None
        expected = getattr(self.server, "cloud_gate_uid", None)
        if (expected is None and cloud_mode()) or \
                (expected is not None and cloud_hub.peer_uid(self.connection) != expected):
            self.json(403, {"error": "unauthorized local peer on cloud socket", "auth": "cloud_peer_uid"})
            return None
        try:
            cloud_hub.parse_cloud_headers(self.headers)
        except ValueError as e:
            self.json(403, dict(refusal_body(e), auth="cloud_cert_invalid"))
            return None
        cert = self._cloud_cert_lookup()
        if cert is None:
            return None
        token = self.bearer()
        if cert["role"] == "device":
            self.ui_device = cert["device"]
            if token is not None and not device_key_matches(cert["device"], token):
                self.contact(cert["device"], "device_key_mismatch", f"this is not {cert['device']}'s device key")
                return None
        else:
            self.ui_device = None
            if token is not None and not owner_key_matches(token):
                self.refuse_counted("owner", "owner_key_mismatch", "this is not the key of the owner's computer")
                return None
        return cert

    def ui_cloud_device_pair(self):
        """POST /ui/cloud/devices/pair {"db", "kind", "csr_pem", "label"?, "days"?, "request_id"?} (C-M5), the
        owner's computer only, by the owner's own hand (owners_own_hand, C2b-M4: never an AI session with the owner
        tools, nor a program), on a cloud hub: a new owner device, its device key and its certificate in one call, so
        neither waits for the other (the third deadlock of the plan review). The device gets the next free name of its
        kind (device_name_free), the certificate that name as its CN (signed outside LOCK), and cloud_pair_device does
        the rest in the turn of the hub's writes. 201: {device, label, device_key, cert_pem, ca_pem, tbs_sha256, cn,
        not_after}. The device key is in this answer alone: the hub keeps its SHA-256. The same request_id (a UUID)
        with the same fields, within CLOUD_PAIR_KEEP, gives the same device and certificate again with a new device key
        while that device has not called the hub (cloud_pair_again, C2b-S5): a lost answer takes none of the owner's
        places. A pairing is never an owner tool, so it is no ui_command."""
        if not self.ui_allowed():
            return
        try:
            owners_own_hand(self, OWNER_DEVICE_HAND, "POST /ui/cloud/devices/pair")
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        if not cloud_mode():
            return self.json(409, {"error": "You can connect a device this way only in Founderizer Cloud.",
                                   "code": "not_cloud"})
        if not CFG.get("cloud_ca_dir"):
            return self.json(503, {"error": "Founderizer isn’t set up for cloud connections yet."})
        data = self.cloud_form(("db", "kind", "csr_pem", "label", "days", "request_id"))
        if data is None:
            return
        if data.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        request = None
        if data.get("request_id") is not None:
            request_id = data["request_id"]
            try:
                if not isinstance(request_id, str) or str(uuid.UUID(request_id)) != request_id.lower():
                    raise ValueError()
            except (ValueError, AttributeError):
                return self.json(400, {"error": "request_id must be a UUID"})
            request = (request_id.lower(), hashlib.sha256(json.dumps(
                {k: data.get(k) for k in ("kind", "csr_pem", "label", "days")}, sort_keys=True).encode()).hexdigest())
            try:
                with kit_lock():
                    again = cloud_pair_again(*request)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
            if again is not None:
                return self.json(201, again, {"Cache-Control": "no-store"})
        kind, label, days = data.get("kind"), data.get("label"), data.get("days", CLOUD_CERT_DAYS)
        if kind not in OWNER_DEVICE_KINDS:
            return self.json(400, {"error": f"Choose one of these types: {', '.join(sorted(OWNER_DEVICE_KINDS))}."})
        if label is not None and not (isinstance(label, str) and 1 <= len(label) <= 40 and label.strip() == label
                                      and "\n" not in label):
            return self.json(400, {"error": "Enter a label of 1 to 40 characters on one line."})
        if type(days) is not int or not 1 <= days <= 365:
            return self.json(400, {"error": "Enter a number of days from 1 to 365."})
        taken = owner_devices()
        if len(taken) >= OWNER_DEVICE_LIMIT:
            return self.json(409, {"error": f"The owner already has {OWNER_DEVICE_LIMIT} devices. Remove one before adding another."})
        device, named = device_name_free(kind, taken)
        try:
            issued = cloud_hub.issue_device_cert(CFG["cloud_ca_dir"], data.get("csr_pem"), device, days=days,
                                                 log=lambda msg: log("hub", msg))
        except ValueError as e:
            return self.json(400, refusal_body(e))
        try:
            with kit_lock():
                result = (request and cloud_pair_again(*request)) or \
                    cloud_pair_device(device, label or named, kind, issued, request)
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        return self.json(201, result, {"Cache-Control": "no-store"})
