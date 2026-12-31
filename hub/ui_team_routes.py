# hub/ui_team_routes.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the
# one namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the owner's
# apps' routes of Handler for the team, its agents and what they hold: MCP servers, Google, secrets, the vault and the
# door, profiles, resources, memory, duties and knowledge (UiTeamRoutes, a base of Handler).

import contextlib, google, hashlib, hmac, ipaddress, json, lifecycle, mcp, re, refusal_words, releases, secrets, socket
import sqlite3, struct


class UiTeamRoutes:
    """The routes of the owner's apps for the team, its agents and what they hold, and what
    only they use: methods of Handler, which takes them as its second base. Each one runs as a method of
    Handler (self is its request)."""


    def ui_teams_claim(self):
        """POST /ui/teams/claim {"claim_key"}: the key of a purchase of Founderizer for Teams, which the owner's app
        gives its hub (teams-design-1-shop-and-licence.md 3.11). The hub trades it at the release channel with its own
        fleet id (releases.claim, the command's `outside` call, so no network call runs under LOCK), keeps the token
        only when our entitlement key signed it for this fleet with plan `teams` (teams_token, then store_entitlement),
        and answers the field `teams` as GET /ui/state has it. A refusal of the platform comes back with its status and
        its `says` line; no answer, or an answer that is not such a token, is a 502. Either leaves no record and
        changes nothing, and the key that waits on the owner's computer is given again later.

        The key is a credential for one use, so what the owner-command record keeps of this call is its SHA-256, as
        the token's route keeps of the token: the key is in no row of ui_controls, no result and no log line. The route
        is the owner's computer's alone: no device reaches it (device_may)."""
        passing = {}

        def read(data):
            key = data.get("claim_key")
            if not (isinstance(key, str) and 0 < len(key.strip()) <= 64):
                raise ValueError("claim_key must be the key of a purchase of Founderizer Business")
            passing["key"] = key.strip()
            return {"claim_key_sha256": hashlib.sha256(passing["key"].encode()).hexdigest()}

        def outside(body):
            with LOCK:
                channel, fleet = release_channel(), fleet_id()
            try:
                url = releases.licence_endpoint(channel, releases.CLAIM_PATH)
            except releases.Untrusted as e:
                raise Refusal(502, str(e)) from None
            answer = releases.claim(url, passing["key"], fleet, timeout=releases.CLAIM_WAIT)
            if answer["token"] is None:
                log("owner", f"the claim of Founderizer for Teams was not taken: the release channel answered "
                             f"{answer['status']}" + (f" ({answer['error']})" if answer["error"] else ""))
                status = answer["status"]
                # A 401 or 403 of the platform (test_shop, or something in front of the site) is a 409 here: the
                # owner's tools read the hub's own 401 and 403 as a refusal of their caller (owner_mcp `call`,
                # OwnerHub), and would send the agent to the owner-machine setup (the coordinator's D65 read).
                status = 409 if status in (401, 403) else status
                # The platform's code goes with its words (`claim_error`, one of releases.CLAIM_ERRORS), so that the
                # app counts a refusal of the key apart from the hub's own refusals and from an outage (D65).
                raise Refusal(status if 400 <= status < 500 or status == 503 else 502, answer["says"],
                              extra={"claim_error": answer["error"]} if answer["error"] else None)
            return answer

        def act(body, answer):
            if not teams_token(answer["token"]):
                log("owner", "the claim of Founderizer for Teams got a token that is not this fleet's licence signed "
                             "by our entitlement key, so the hub did not keep it")
                raise Refusal(502, "the release channel answered with a token that is not this fleet's licence of "
                                   "Founderizer Business")
            try:
                store_entitlement(answer["token"], answer["renews"])
            except releases.Untrusted as e:
                raise Refusal(502, str(e)) from None
            return {"teams": teams_state()["teams"]}

        return self.ui_command("teams/claim", read, act, outside=outside)

    def ui_team_reload(self):
        """Apply team.json again from a revision of the hub's own commits without a restart (the owner MCP's
        reload_team; reload_team refuses a commit of another writer)."""
        def read(data):
            rev = data.get("revision")
            if not isinstance(rev, str) or not REVISION.match(rev.lower()):
                raise ValueError("Choose a valid saved version.")
            return {"revision": rev.lower()}

        hand = self.owner_hand()        # Door's read of the binding rows, S3: the new team's hosts as each write's
        return self.ui_command("team/reload", read, lambda body: reload_team(body["revision"], hand), kit=True)

    def ui_team(self, query):
        """The reporting lines for the owner's editor (owner API 1.6)."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        kit_reads_ahead(["team.json"])         # git outside LOCK
        rev = kit_revision(fresh=True)          # before the moment: a reload after it makes the next write's base stale
        # a moment of the records (state_moment): every agent's runtime_switch_targets, each a running_turns, holds no
        # writer back. Under LOCK this read held every writer for 46 seconds on the owner's hub (18 December 2026,
        # T-12016), as /ui/costs did before T-11669.
        with state_moment():
            try:
                _, digest, lines = team_view(rev)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
            # only the agents of these lines: every released app refuses the whole answer for another name in
            # open_tasks (TeamSnapshot.validate since 1.6), such as an open task of an agent that team.json lost
            named = {line["agent"] for line in lines}
            # the open tasks from their own index, as TASK_WAITS: grouped alone, SQLite goes through every task
            busy = {r["owner"]: r["c"] for r in q(
                f"SELECT owner, COUNT(*) c FROM tasks WHERE id IN (SELECT id FROM tasks WHERE {OPEN_TASK} AND id>0) "
                "GROUP BY owner") if r["owner"] in named}
            team = json.loads(git_blob(rev, "team.json"))
            for line in lines:              # owner API 1.9: the settings at this revision, and what the runtime reported
                line.update(team_line_settings(team, line["agent"]))
            machines = machine_readiness(team)
            covered = protected_logins()        # owner feature secrets: the catalog, its masks and its grants
            grants = {}
            for name, a in team["agents"].items():
                for ref, grant in (a.get("secrets") or {}).items():
                    grants.setdefault(ref, {})[name] = grant
            delivered = {}          # owner feature central_vault: the newest delivery to each machine
            for r in q("SELECT * FROM deposits WHERE id IN (SELECT MAX(id) FROM deposits GROUP BY login, machine)"):
                delivered.setdefault(r["login"], {})[r["machine"]] = deposit_view(r)
            catalog = {ref: dict(entry, kind=entry.get("kind", "login"), protected=ref in covered,
                                 grants=grants.get(ref, {}), deliveries=delivered.get(ref, {}))
                       for ref, entry in (team.get("logins") or {}).items()}
            for ref, store in store_key_targets().items():      # the door's stage B: a key that is in a store too
                for held in [r for r in catalog if r.lower() == ref]:
                    catalog[held]["store"] = store
            made = created_logins()
        return self.json(200, dict(db=generation, revision=rev, sha256=digest, lines=lines, open_tasks=busy,
                                   accounts=team.get("accounts") or {},
                                   logins=catalog, created_logins=made, machines=machines,
                                   default_models=default_models(team),         # owner feature default_models
                                   **integrations_view(team, lines)), {"Cache-Control": "no-store"})

    def ui_team_lines_read(self, query):
        """GET /ui/team/lines (SPEC-V34 3.A4.1, the page team_lines): the reporting lines alone, as the base of
        set_reporting_lines, {db, revision, sha256, lines, masked}. Each line is {agent, role, reports_to} and nothing
        more: team_view's machine and runtime stay out, as do the settings, logins and accounts of GET /ui/team. The
        revision and the SHA-256 of team.json are read together under LOCK, as GET /ui/team reads them. scrub() runs
        on the lines for every caller; when it masked any value, `sha256` is null and `masked` true, so that no write
        can take a masked roster as its base. Never cut or packed.

        clean_hidden=1 (SPEC-V34 3.A1.3) adds `applied` and `_mcp_meta` {boot, hidden_detected?,
        hidden_check_failed?, masked?}: the hidden characters of each value after scrub(), counted and never removed,
        because the lines back a write. A `?` key is there only when it is above zero or true. Without it, none of
        these keys is in the answer."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        clean = query.get("clean_hidden")
        if clean not in (None, "0", "1"):
            return self.json(400, {"db": generation, "error": "clean_hidden must be 0 or 1"})
        kit_reads_ahead(["team.json"])         # git outside LOCK
        with LOCK:
            rev = kit_revision(fresh=True)
            try:
                _, digest, lines = team_view(rev)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
        lines = [{"agent": l["agent"], "role": l["role"], "reports_to": l["reports_to"]} for l in lines]
        shown = scrub(lines)
        masked = shown != lines
        answer = dict(db=generation, revision=rev, sha256=None if masked else digest, lines=shown, masked=masked)
        if clean == "1":
            meta, detected = {"boot": CHANGE["boot"]}, 0
            for line in shown:
                for key in ("agent", "role", "reports_to"):
                    if isinstance(line[key], str):
                        _, removed, _, failed = hidden_counted(line[key], "the reporting lines")
                        detected += removed
                        if failed:
                            meta["hidden_check_failed"] = True
            if detected:
                meta["hidden_detected"] = detected
            if masked:
                meta["masked"] = True
            answer.update(applied=["clean_hidden"], _mcp_meta=meta)
        return self.json(200, answer, {"Cache-Control": "no-store"})

    def ui_team_agent_read(self, agent, query):
        """GET /ui/team/agents/<agent> (SPEC-V34 3.A4.1, the page team_agent): one agent alone, as the base of
        agent_settings, {db, revision, sha256, agent, line, settings, open_tasks, partial, masked}. `line` is {agent,
        role, reports_to}, as GET /ui/team/lines gives it; `settings` is what GET /ui/team gives the agent's line beside
        those (team_line_settings: its machine and runtime are in settings.placement); `open_tasks` is the number of its
        open tasks. The team's accounts, logins, machines and integrations stay out, and so do the agent's own repos,
        tools and Google levels (integrations_view), so `partial` is always true. The revision and the SHA-256 of
        team.json are read together under LOCK, as GET /ui/team reads them, and the settings are of that revision.
        scrub() runs on the agent, its line and its settings for every caller; when it masked any value, `sha256` is
        null and `masked` true, so that no write takes masked settings as its base, and POST /ui/team/agents/<agent>
        refuses a tool's change of a masked value (masked_settings_protected). Never cut or packed. 404 no_such_agent
        for a name that team.json does not hold at that revision. The optional chat_stop identifies a message in
        progress. Its mask affects _mcp_meta only, since the message is outside team.json.

        clean_hidden=1 (SPEC-V34 3.A1.3) adds `applied` and `_mcp_meta` {boot, hidden_detected?,
        hidden_check_failed?, masked?}, as GET /ui/team/lines does: the hidden characters of each text of the line and
        the settings after scrub(), counted and never removed, because the settings back a write. A `?` key is there
        only when it is above zero or true. Without it, none of these keys is in the answer."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        clean = query.get("clean_hidden")
        if clean not in (None, "0", "1"):
            return self.json(400, {"db": generation, "error": "clean_hidden must be 0 or 1"})
        kit_reads_ahead(["team.json"])         # git outside LOCK
        with LOCK:
            rev = kit_revision(fresh=True)
            try:
                team, digest, lines = team_view(rev)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
            line = next((l for l in lines if l["agent"] == agent), None)
            if line is None:
                return self.json(404, refusal_words.answer("no_such_agent"))
            settings = team_line_settings(team, agent)
            busy = q1(f"SELECT COUNT(*) c FROM tasks WHERE owner=? AND {OPEN_TASK}", (agent,))["c"]
            stop = chat_stoppable(agent)
        seen = {"agent": agent, "settings": settings,
                "line": {"agent": line["agent"], "role": line["role"], "reports_to": line["reports_to"]}}
        shown = scrub(seen)
        masked_settings = shown != seen
        answer = dict(db=generation, revision=rev, sha256=None if masked_settings else digest, agent=shown["agent"],
                      line=shown["line"], settings=shown["settings"], open_tasks=busy, partial=True,
                      masked=masked_settings)
        if stop:
            answer["chat_stop"] = scrub(stop)
        if clean == "1":
            meta, detected, texts = {"boot": CHANGE["boot"]}, 0, [shown["line"], shown["settings"]]
            while texts:
                value = texts.pop()
                if isinstance(value, dict):
                    texts += value.values()
                elif isinstance(value, list):
                    texts += value
                elif isinstance(value, str):
                    _, removed, _, failed = hidden_counted(value, "the agent's settings")
                    detected += removed
                    if failed:
                        meta["hidden_check_failed"] = True
            if detected:
                meta["hidden_detected"] = detected
            if masked_settings or (stop and answer["chat_stop"] != stop):
                meta["masked"] = True
            answer.update(applied=["clean_hidden"], _mcp_meta=meta)
        return self.json(200, answer, {"Cache-Control": "no-store"})

    def ui_team_lines(self):
        def read(data):
            base, lines = data.get("base_sha256"), data.get("lines")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            if not isinstance(lines, list) or not lines or not all(
                    isinstance(l, dict) and set(l) == {"agent", "role", "reports_to"} and isinstance(l["agent"], str)
                    and l["role"] in ("manager", "lead", "worker") and (l["reports_to"] is None or isinstance(l["reports_to"], str))
                    for l in lines):
                raise ValueError("lines must be a list of {agent, role, reports_to}")
            return {"base_sha256": base, "lines": lines}
        # a change of role refuses for the agent's open tasks, which must still be so when the commit lands
        return self.ui_command("team/lines", read, lambda body: save_lines(body["base_sha256"], body["lines"]),
                               kit=True)

    def ui_team_agent(self, agent):
        """One agent's model, effort, capabilities and activation (owner API 1.9), committed like the reporting lines.
        A command of the owner tools gets 409 masked_settings_protected for a field whose saved value scrub() masks, and
        reads its refusals and its receipt after scrub() (SPEC-V34 3.A1.3; act below)."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "base_sha256", "active", "model", "effort", "can", "title",
                                        "expertise", "account", "screen", "vault", "runtime", "vault_create",
                                        "web_hosts", "reviewer"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            if "vault_create" in data:      # create_login: the agent's permission, in a command of its own
                if not isinstance(data["vault_create"], bool):
                    raise ValueError("vault_create must be true or false")
                if set(data) - {"request_id", "db", "base_sha256", "vault_create"}:
                    raise ValueError("vault_create is set in a command of its own")
            if "reviewer" in data:          # gate step 7: the reviewer mark, in a command of its own
                if not isinstance(data["reviewer"], bool):
                    raise ValueError("reviewer must be true or false")
                if set(data) - {"request_id", "db", "base_sha256", "reviewer"}:
                    raise ValueError("reviewer is set in a command of its own")
            if "vault" in data:             # owner feature vault_access: broker access, in a command of its own
                if data["vault"] not in ("broker", "none"):
                    raise ValueError("vault must be broker or none")
                if set(data) - {"request_id", "db", "base_sha256", "vault"}:
                    raise ValueError("Set up Secrets separately.")
            if "runtime" in data:           # owner feature runtime_switch / runtime_switch_multi
                if data["runtime"] not in RUNTIMES:
                    raise ValueError(f"runtime must be one of {', '.join(sorted(RUNTIMES))}")
                if set(data) - {"request_id", "db", "base_sha256", "runtime", "account", "model"}:
                    raise ValueError("runtime is set in a command of its own")
            base = data.get("base_sha256")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            body = {"agent": agent, "base_sha256": base}
            if "active" in data:
                if not isinstance(data["active"], bool):
                    raise ValueError("active must be true or false")
                body["active"] = data["active"]
            for key, pattern, words in (("model", MODEL_NAME, "1 to 120 characters of A-Z a-z 0-9 . _ : / - [ ]"),
                                        ("effort", EFFORT_NAME, "1 to 20 letters a-z")):
                if key in data:
                    if data[key] is not None and not (isinstance(data[key], str) and pattern.fullmatch(data[key])):
                        raise ValueError(f"{key} must be {words}, or null")
                    body[key] = data[key]
            if "can" in data:
                can = data["can"]
                if not isinstance(can, list) or not all(isinstance(c, str) and c in CAPABILITIES for c in can) \
                        or len(set(can)) != len(can):
                    raise ValueError("can must be different values from shell, web, browser and screen")
                body["can"] = [c for c in CAPABILITIES if c in can]
            if "title" in data:             # owner API 1.10: the logical identity, apart from the machine
                title = data["title"]
                if title is not None and not (isinstance(title, str) and 1 <= len(title.strip()) <= 60 and "\n" not in title):
                    raise ValueError("title must be one line of 1 to 60 characters, or null")
                body["title"] = title.strip() if title is not None else None
            if "expertise" in data:
                tags = data["expertise"]
                if not isinstance(tags, list) or len(tags) > 8 or not all(isinstance(x, str) and TAG.fullmatch(x) for x in tags) \
                        or len(set(tags)) != len(tags):
                    raise ValueError("expertise must be up to 8 different tags of 1 to 30 characters a-z 0-9 -")
                body["expertise"] = tags
            if "account" in data:
                if data["account"] is not None and not (isinstance(data["account"], str) and ENTRY_ID.fullmatch(data["account"])):
                    raise ValueError("account must be an account ID, or null")
                body["account"] = data["account"]
            if "screen" in data:            # owner API 1.11: both keys; null is the screen runtime's default
                s = data["screen"]
                if not isinstance(s, dict) or set(s) != {"model", "effort"} or \
                        not (s["model"] is None or (isinstance(s["model"], str) and MODEL_NAME.fullmatch(s["model"]))) or \
                        not (s["effort"] is None or (isinstance(s["effort"], str) and EFFORT_NAME.fullmatch(s["effort"]))):
                    raise ValueError("screen must be {model, effort}: a model name or null, and an effort name or null")
                body["screen"] = {"model": s["model"], "effort": s["effort"]}
            if "web_hosts" in data:         # the host list: its hosts, or [] or null for none
                hosts = data["web_hosts"]
                try:
                    body["web_hosts"] = lifecycle.web_hosts(hosts) if hosts not in (None, []) else []
                except ValueError as e:
                    raise ValueError(f"web_hosts must be {e}, or [] for none") from None
            if "vault" in data:
                body["vault"] = data["vault"]
            if "runtime" in data:
                body["runtime"] = data["runtime"]
            if "vault_create" in data:
                body["vault_create"] = data["vault_create"]
            if "reviewer" in data:
                body["reviewer"] = data["reviewer"]
            if len(body) == 2:
                raise ValueError("Choose at least one agent setting to change.")
            return body

        def act(body):
            # SPEC-V34 3.A1.3: a command of the owner tools (an AI session's hand) sets no field whose saved value
            # scrub() masks (masked_settings_guard, before every other check), and reads its refusal and its receipt
            # after scrub(). The owner's own apps' commands run as before, byte for byte.
            tool = CALL.hand == "tool"
            if tool:
                masked_settings_guard(agent, body)
            try:
                result = (save_vault(agent, body) if "vault" in body
                          else save_runtime(agent, body) if "runtime" in body
                          else save_vault_create(agent, body) if "vault_create" in body
                          else save_reviewer(agent, body) if "reviewer" in body
                          else save_agent_settings(agent, body))
            except Refusal as e:
                shown = refusal_scrubbed(e) if tool else e
                if shown is e:
                    raise
                raise shown from None
            return scrub(result) if tool else result
        # A switch of runtime, a stop (active false), a host list and a reviewer mark each refuse for the agent's open
        # or running work, which must still be so when their commit lands: they keep LOCK for it (ui_command, unlocked).
        return self.ui_command(f"team/agents/{agent}", read, act,
                               unlocked=lambda body: not {"runtime", "web_hosts", "reviewer"} & set(body) and
                               body.get("active") is not False)

    def team_entry(self, route, what, fields, check, save, ident=None):
        """POST /ui/team/accounts and /ui/team/logins: create or replace, or {"delete": true}.
        ident: the entry's own ID rule (a function that gives the ID or raises ValueError), for /ui/team/logins."""
        def read(data):
            base = data.get("base_sha256")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            eid = data.get(what)
            if ident:
                eid = ident(eid)
            elif not isinstance(eid, str) or not ENTRY_ID.fullmatch(eid):
                raise ValueError(f"{what} must be an ID of 2 to 31 characters a-z 0-9 - that starts with a letter")
            deleting = "delete" in data
            if deleting and data["delete"] is not True:
                raise ValueError("delete must be true, or absent")
            extra = sorted(set(data) - {"request_id", "db", "base_sha256", what} - ({"delete"} if deleting else set(fields)))
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            return dict({"base_sha256": base, what: eid}, **({"delete": True} if deleting else check(data)))
        return self.ui_command(route, read, save, unlocked=True)

    def owner_hand(self):
        """request_hand of this owner request: its client's label, its address and its session. Also the hand of a
        route's read step that refuses a bind from a hand which is not the owner's own (outside_bind_allowed, UI-API.md
        1.395) before any command is kept: the hand that ui_command gives command_run. ui_allowed and the check of the
        session's form came first, and the device of the address comes from the same lookup as ui_allowed's
        (owner_device_at), made again here."""
        session = (self.headers.get("X-Fleet-Session") or "").strip() or None
        return request_hand(self.headers.get("X-Fleet-Client", "").strip(), self.request_device(),
                            None, None, session)

    def binding_connect_hand(self, what, tool=False):
        """Refuse the start or the end of a sign-in that binds an outside account to the fleet, from a hand that no
        honest caller of the route has (Door's rule 5 for these routes): an MCP server's Connect is no tool of the
        owner's (owner_mcp.NOT_TOOLS), so it takes the owner's own app only; a Google Connect is also the owner MCP's
        connect_google, which opens Google's page in the Mac's browser and takes the code on its own listener, so it
        takes a tool too (tool=True). Any other program is refused."""
        hand = self.owner_hand()
        if hand not in BINDING_OWNER_HANDS and not (tool and hand == "tool"):
            raise Refusal(409, f"Only the owner's app starts and ends {what}.")

    def ui_team_account(self):
        def check(data):
            provider, title = data.get("provider"), data.get("title", "")
            if not isinstance(provider, str) or not TAG.fullmatch(provider):
                raise ValueError("provider must be 1 to 30 characters a-z 0-9 -, for example openai")
            if not (isinstance(title, str) and len(title) <= 60 and "\n" not in title):
                raise ValueError("title must be one line of at most 60 characters")
            # the AI providers build: kind, secret, address and model, of an account with a key or a model server
            fields = account_fields(data)
            refused = binding_host_refusal(self.owner_hand(), fields.get("address"), TEAM,
                                           "account")         # Door's row A9 (and A10 with it)
            if refused:
                raise refused
            return dict({"provider": provider, "title": title.strip()}, **fields)
        # owner API 1.186: `login` is the owner MCP's name of `secret`, whose tools never name a field like a value
        return self.team_entry("team/accounts", "account", ACCOUNT_FIELDS + ("login",), check, save_account)

    @staticmethod
    def login_reference(value):
        if not isinstance(value, str) or not BWS_REF.fullmatch(value):
            raise ValueError("Choose a saved login from Secrets.")
        return value.lower()

    def ui_team_login(self):
        """POST /ui/team/logins (owner feature secrets): the owner's label of one login reference, and the https
        address where it is used (site), which a check that sends the key must keep to (support plan F5). No value."""
        def check(data):
            title = data.get("title")
            if not (isinstance(title, str) and "\n" not in title and 1 <= len(title.strip()) <= 60):
                raise ValueError("title must be one line of 1 to 60 characters")
            if data.get("site", "") != "" and not login_site(data["site"]):
                raise ValueError("site must be the https address where the login is used, with a host, or \"\" to "
                                 "take it away")
            refused = binding_host_refusal(self.owner_hand(), data.get("site"), TEAM, "login")     # Door's row A11
            if refused:
                raise refused
            if data.get("form", "") != "" and not lifecycle.key_form(data["form"], full=True):   # the key swap
                raise ValueError("form must be how the key goes into a request: " + ", ".join(lifecycle.KEY_FORMS) +
                                 " (words of the Authorization header), or header:<name> (the whole value of that "
                                 "one header), where <name> is 1 to 64 small letters, digits and -, holds key, token, "
                                 "secret or auth, and is no " + ", ".join(lifecycle.KEY_HEADER_NEVER) + " and no "
                                 "sec-* name, and holds no " + ", ".join(lifecycle.KEY_HEADER_NEVER_PARTS) +
                                 "; or \"\" to take it away")
            out = dict({"title": title.strip()}, **{k: data[k] for k in ("site", "form") if k in data})
            if "note" in data:          # the owner's words for the secret's note, or "" to take it away; a note
                if not isinstance(data["note"], str):       # that holds a registered login is command_run's refusal
                    raise ValueError("note must be the note's words, or \"\" to take the note away")
                out["note"] = note_text(data["note"])
            return out
        return self.team_entry("team/logins", "login", ("title", "site", "form", "note"), check, save_login,
                               ident=self.login_reference)

    @staticmethod
    def integration_base(data, fields):
        extra = sorted(set(data) - {"request_id", "db", "base_sha256", *fields})
        if extra:
            raise ValueError(f"unknown field {extra[0]}")
        base = data.get("base_sha256")
        if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
            raise ValueError("base_sha256 must be the SHA-256 of team.json")
        return base

    def ui_team_repo(self):
        """POST /ui/team/repos (owner feature integrations): who may use one GitHub repository, and at which level. repo
        may also be a list of repositories that all get this access, in one change and one message to the manager
        (9 November 2026: an agent may hold up to REPOS_MOST, and one grant for each would be as many of both)."""
        def read(data):
            base = self.integration_base(data, ("repo", "access", "agent", "level"))
            repo, access = data.get("repo"), data.get("access")
            names = repo if isinstance(repo, list) else [repo]
            if not names or len(names) > REPOS_MOST or not all(
                    isinstance(r, str) and REPO_NAME.fullmatch(r.strip().lower()) for r in names) or \
                    len({r.strip().lower() for r in names}) != len(names):
                raise ValueError(f"Enter a GitHub project in the format owner/project, or list up to {REPOS_MOST} "
                                 "different projects.")
            repo = [r.strip().lower() for r in names] if isinstance(repo, list) else repo
            if "agent" in data or "level" in data:      # owner feature repo_picker: one agent, the others stay
                agent, level = data.get("agent"), data.get("level")
                if "access" in data or not ("agent" in data and "level" in data):
                    raise ValueError("give access, or agent and level, not both")
                if not isinstance(agent, str) or not AGENT_NAME.match(agent) or (level is not None and
                                                                                 level not in REPO_ACCESS):
                    named = ", ".join(f'"{x}"' for x in REPO_ACCESS)
                    raise ValueError(f"Enter an agent’s name and choose an access level from {named}. Leave the level "
                                     "blank to remove access to the projects.")
                return {"base_sha256": base, "repo": repo if isinstance(repo, list) else repo.strip().lower(),
                        "agent": agent, "level": level}
            if not isinstance(access, dict) or not all(isinstance(n, str) and AGENT_NAME.match(n) and v in REPO_ACCESS
                                                       for n, v in access.items()):
                named = ", ".join(f'"{x}"' for x in REPO_ACCESS[:-1]) + f' or "{REPO_ACCESS[-1]}"'
                raise ValueError(f"access must map agent names to {named}; {{}} removes the repository")
            return {"base_sha256": base, "repo": repo if isinstance(repo, list) else repo.strip().lower(),
                    "access": dict(sorted(access.items()))}
        return self.ui_command("team/repos", read, save_repo_reached,
                               outside=lambda body: github_reach(GITHUB_REACH_WAIT if body.get("access") or
                                                                 body.get("level") else 0), unlocked=True)

    def ui_team_tool(self):
        """POST /ui/team/tools (owner feature integrations): the agents that get one tool of the catalog."""
        def read(data):
            base, tool, names = self.integration_base(data, ("tool", "agents")), data.get("tool"), data.get("agents")
            catalog = tool_catalog(TEAM)
            if not isinstance(tool, str) or tool not in catalog:
                raise ValueError(f"tool must be one of the catalog or of the owner's MCP servers: {', '.join(catalog)}")
            if not isinstance(names, list) or not all(isinstance(n, str) and AGENT_NAME.match(n) for n in names) or \
                    len(set(names)) != len(names):
                raise ValueError("agents must be a list of different agent names")
            return {"base_sha256": base, "tool": tool, "agents": sorted(names)}
        return self.ui_command("team/tools", read, save_tool, unlocked=True)

    @staticmethod
    def google_account_field(value, what="account"):
        """An account's email from the app, saved in lower case."""
        if not isinstance(value, str) or not google_account(value.lower()):
            raise ValueError(f"{what} must be an email address: at most 254 characters, one @, no space")
        return value.lower()

    def ui_team_google(self):
        """POST /ui/team/google (owner feature google): the agents' levels of Google Drive or Gmail of one account."""
        def read(data):
            base = self.integration_base(data, ("account", "service", "access", "folder"))
            account, service, access = self.google_account_field(data.get("account")), data.get("service"), \
                data.get("access")
            if not isinstance(service, str) or service not in GOOGLE_LEVELS:
                raise ValueError('service must be "drive" or "gmail"')
            if not isinstance(access, dict) or not all(isinstance(n, str) and AGENT_NAME.match(n) and
                                                       v in GOOGLE_LEVELS[service] for n, v in access.items()):
                raise ValueError(f"access must map agent names to {', '.join(GOOGLE_LEVELS[service])}; {{}} removes "
                                 f"{service} of this account from every agent")
            body = {"base_sha256": base, "account": account, "service": service, "access": dict(sorted(access.items()))}
            if data.get("folder") is not None:      # one folder of the account (drive_folders): a link or its ID
                if service != "drive":
                    raise ValueError('folder is for the service "drive"')
                body["folder"] = google_folder_id(data["folder"])
            return body
        return self.ui_command("team/google", read, save_google, kit=True, outside=google_folder_found)

    def ui_team_access(self):
        """POST /ui/team/access (owner feature machine_access): how the fleet reaches one machine -- its SSH user,
        its SSH port and whether Screen Sharing answers there -- or {"delete": true} to take that record out.

        It is a command of team.json like every other owner change (`save_access`), and it is the only writer of
        the `access` map besides a server's own join. The one thing the owner must say is the user, which is the one
        thing nothing can derive. The port has its default here. Screen Sharing has none: a call that does not name it
        keeps what the record says, or says nothing, and then a Mac's own reading decides (screen_on_page). Written as
        false, a call for the SSH user alone took the button from a Mac, and nobody had said no."""
        # Whether the call names Screen Sharing stands beside the body, whose form stays: false without a name. The body
        # is the command's receipt, and a client whose answer was lost asks again also after an update of the hub.
        found = {}

        def read(data):
            base = self.integration_base(data, ("machine", "ssh_user", "ssh_port", "screen_sharing", "delete"))
            machine = data.get("machine")
            if not isinstance(machine, str) or not SERVER_NAME.fullmatch(machine):
                raise ValueError("machine must be the name of a server of this fleet")
            if data.get("delete") is not None:
                if data["delete"] is not True or set(data) & {"ssh_user", "ssh_port", "screen_sharing"}:
                    raise ValueError("delete must be true, without ssh_user, ssh_port or screen_sharing")
                return {"base_sha256": base, "machine": machine, "delete": True}
            user = data.get("ssh_user")
            if not isinstance(user, str) or not SSH_USER.fullmatch(user.strip()):
                raise ValueError("ssh_user must be the user this server is reached as: 1 to 32 characters, a "
                                 "letter or _ first, then letters, digits, . _ or -")
            port = data.get("ssh_port", 22)
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError("ssh_port must be a port from 1 to 65535")
            sharing = data.get("screen_sharing", False)
            if not isinstance(sharing, bool):
                raise ValueError("screen_sharing must be true or false")
            found["named"] = "screen_sharing" in data
            return {"base_sha256": base, "machine": machine, "ssh_user": user.strip(), "ssh_port": port,
                    "screen_sharing": sharing}

        def still(body, stored):
            """A call that names Screen Sharing repeats only a call that left the record as it says: their bodies are
            the same, false, also where the first one said nothing and the record kept its true, or had no word."""
            if found.get("named") and (stored.get("access") or {}).get("screen_sharing") is not body["screen_sharing"]:
                raise Refusal(409, code="command_reused")
        return self.ui_command("team/access", read, lambda body: save_access(body, found.get("named", False)),
                               unlocked=True, still=still)

    def ui_team_mcp(self):
        """POST /ui/team/mcp (owner feature mcp): one of the owner's own MCP servers, new, changed or deleted. The
        server is a name and a place, never a secret: a url server with auth oauth gets its token from the hub's
        Connect, and one with auth key from an API key that the agent reads."""
        def read(data):
            base = self.integration_base(data, ("name", "server", "delete"))
            name = data.get("name")
            if not isinstance(name, str) or not MCP_NAME.fullmatch(name):
                raise ValueError("name must be 1 to 31 characters a-z 0-9 - that start with a letter")
            if data.get("delete") is not None:
                if data["delete"] is not True or "server" in data:
                    raise ValueError("delete must be true, without server")
                return {"base_sha256": base, "name": name, "delete": True}
            server = data.get("server")
            mcp_package_age(mcp_server(name, server, new=True))     # ValueError with the reason; new: the owner's write (D33)
            refused = binding_mcp_refusal(self.owner_hand(), server, TEAM, name)     # Door's row A7
            if refused:
                raise refused
            return {"base_sha256": base, "name": name, "server": server}
        return self.ui_command("team/mcp", read, save_mcp, outside=lambda _body: google_vault_ask(), unlocked=True)

    def mcp_name_field(self, data, team=None):
        """The name of one owner MCP server with auth oauth, as the applied team.json has it now."""
        name = data.get("name")
        if not isinstance(name, str) or not MCP_NAME.fullmatch(name):
            raise ValueError("Choose a tool connected to your team.")
        entry = ((team or TEAM).get("mcp") or {}).get(name)
        if not isinstance(entry, dict):
            raise Refusal(404, f"no MCP server {name}")
        if entry.get("auth") != "oauth":
            raise Refusal(409, MCP_NO_OAUTH)
        if lifecycle.mcp_expanded(entry):       # a server saved before the rule, which no session loads: no sign-in
            raise refusal_words.Coded("mcp_url_replaced", server=name)
        return name

    def ui_mcp_connect(self):
        """POST /ui/mcp/connect: a new pending Connect of one server, which takes the place of the earlier one. The hub
        finds the server's OAuth endpoints and registers itself as a client when the server offers it; the app opens
        the answer's url in the owner's browser and catches the code on its loopback address."""
        made = {}

        def read(data):
            self.binding_connect_hand("an MCP server's sign-in")       # Door's row A8
            self.only(data, ("name", "redirect_uri", "client"))
            uri, client = data.get("redirect_uri"), data.get("client")
            port = GOOGLE_REDIRECT.fullmatch(uri) if isinstance(uri, str) else None
            if not port or not 1024 <= int(port.group(1)) <= 65535:
                raise ValueError("redirect_uri must be http://127.0.0.1:<port>/ with a port from 1024 to 65535")
            if client is not None:          # a server without dynamic registration: the owner's own client
                cid, secret = (client.get("client_id"), client.get("client_secret")) if isinstance(client, dict) else (0, 0)
                if not isinstance(client, dict) or set(client) - {"client_id", "client_secret"} or not (
                        isinstance(cid, str) and 1 <= len(cid) <= 400 and re.fullmatch(r"[!-~]+", cid)) or (
                        secret is not None and not (isinstance(secret, str) and re.fullmatch(r"[!-~]{8,400}", secret))):
                    raise ValueError("client must be {client_id, client_secret} of a client that the owner registered "
                                     "at the server: visible ASCII characters, and client_secret may be left out")
                made["client"] = {"client_id": cid, "client_secret": secret}
            return {"name": self.mcp_name_field(data), "redirect_uri": uri,
                    "client_id": client and made["client"]["client_id"],
                    "client_sha256": client and made["client"]["client_secret"] and
                    hashlib.sha256(made["client"]["client_secret"].encode()).hexdigest()}

        def outside(body):
            """The server's answers, which hold no LOCK (a server that does not answer would stop every other request
            of the hub): its endpoints, and the hub's client there."""
            google_vault_ask()
            self.mcp_writable()         # the finish could not keep it: said before the owner signs in
            name = body["name"]
            entry = self.mcp_connects(name)
            with MCP_LOCK:          # the newest Connect counts, also when an older one's server answers after it
                MCP["turn"] = made["turn"] = MCP.get("turn", 0) + 1
            try:
                found = mcp_discover(entry)
            except mcp.McpError as e:      # why no_oauth: the app saves such a found server with no sign-in
                raise Refusal(502, code="mcp_no_endpoints", names={"server": name, "reason": mcp_why(e)},
                              extra={"why": [e.why]} if e.why else None) from None
            client = made.get("client")
            if not client and not found["registration_endpoint"] and found["takes_metadata"]:
                client = {"client_id": mcp.CLIENT, "client_secret": None}       # PKCE protects it, as a registered one
            if not client:
                if not found["registration_endpoint"]:
                    raise Refusal(409, f"the MCP server {name} registers no client itself: give the client_id of a "
                                       f"client that you registered at the server")
                try:
                    client = mcp.register(found["registration_endpoint"], body["redirect_uri"],
                                          scopes=found["scopes"], grants=found.get("grants") or ())
                except mcp.McpError as e:
                    raise Refusal(502, f"the MCP server {name} refused a new client: {mcp_why(e)}") from None
            return entry, found, client

        def act(body, answers):
            name, (entry, found, client) = body["name"], answers
            url = entry["url"]
            self.mcp_connects(name, url)        # as it is now: the owner can have changed it since
            verifier, challenge = mcp.pkce()
            state, ends = secrets.token_urlsafe(32), now() + MCP_PENDING
            with MCP_LOCK:
                if MCP["turn"] != made["turn"]:
                    raise Refusal(409, code="connect_stale")
                MCP["pending"] = {"name": name, "state": state, "verifier": verifier, "client": client,
                                  "redirect_uri": body["redirect_uri"], "found": found, "url": url,
                                  "marks": {k: entry[k] for k in lifecycle.MCP_APP_MARKS if k in entry},
                                  "expires_at": ends}
            log("owner", f"started a Connect of the MCP server {name}")
            return {"name": name, "state": state, "expires_at": ends, "scopes": found["scopes"],
                    "url": mcp.consent_url(found["authorization_endpoint"], client["client_id"], body["redirect_uri"],
                                           state, challenge, scopes=found["scopes"],
                                           resource=found["resource"] or url)}
        return self.ui_command("mcp/connect", read, act, outside=outside)

    def ui_mcp_finish(self):
        """POST /ui/mcp/finish: the code of the pending Connect for the server's refresh token, which the hub keeps in
        its MCP file only. The command receipt keeps only the SHA-256 of the state and of the code."""
        made = {}

        def read(data):
            self.binding_connect_hand("an MCP server's sign-in")       # Door's row A8
            self.only(data, ("state", "code"))
            state, code = data.get("state"), data.get("code")
            if not (isinstance(state, str) and GOOGLE_PAGE.fullmatch(state)) or \
                    not (isinstance(code, str) and GOOGLE_PAGE.fullmatch(code)):
                raise ValueError("state and code must be the texts of the server's answer")
            made.update(state=state, code=code)
            return {"state_sha256": hashlib.sha256(state.encode()).hexdigest(),
                    "code_sha256": hashlib.sha256(code.encode()).hexdigest()}

        def outside(body):
            """The server's answers, which hold no LOCK, as ui_mcp_connect's: the pending Connect, the exchange of its
            code, and what the server is."""
            google_vault_ask()
            self.mcp_writable()
            with MCP_LOCK:
                p = MCP["pending"]
                if not p or p["expires_at"] < now() or not hmac.compare_digest(p["state"], made["state"]):
                    raise Refusal(409, code="connect_stale")
                MCP["pending"] = None
                MCP.setdefault("finishing", {})[p["name"]] = p["state"]     # until a newer one, or a Disconnect
            name, found, client, marks = p["name"], p["found"], p["client"], p.get("marks") or {}
            self.mcp_connects(name, p["url"])
            try:
                got = mcp.exchange(found["token_endpoint"], client["client_id"], client.get("client_secret"),
                                   made["code"], p["verifier"], p["redirect_uri"],
                                   resource=found["resource"] or p["url"])
                if "app" in marks:      # before anything else uses it: what it gives back is all that the hub keeps
                    got = mcp.app_tokens(marks["app"], got, renew=marks.get("renew") is True)
            except mcp.McpError as e:
                if e.why == "app_permissions":
                    log("owner", f"the MCP server {name} gave a Connect other permissions")
                    raise Refusal(502, str(e)) from None
                if e.why == "token_form":       # the hub refused what the server gave: a new Connect gets the same
                    log("owner", f"the MCP server {name} gave a Connect an access token of another form")
                    raise Refusal(502, code="mcp_token_refused", names={"server": name}) from None
                log("owner", f"the MCP server {name} refused a Connect: {mcp_why(e)}")
                raise Refusal(502, f"the MCP server {name} refused: {mcp_why(e)}. Start Connect again.") from None
            about = {}
            try:                    # what the server is and gives, for the owner's page; never a reason to refuse
                about = mcp.check(p["url"], got["access_token"])
            except mcp.McpError as e:
                log("owner", f"the MCP server {name} took the sign-in; its check failed: {mcp_why(e)}")
            if about.get("note"):
                log("owner", f"the MCP server {name} took the sign-in; it listed no tools: {about['note']}")
            return p, got, about

        def act(body, done):
            p, got, about = done
            name, found, client = p["name"], p["found"], p["client"]
            entry = self.mcp_connects(name, p["url"])       # as it is now: the owner can have changed it since
            marks = {k: entry[k] for k in lifecycle.MCP_APP_MARKS if k in entry}
            with MCP_LOCK:              # or disconnected it, or signed in again, or it is another app or account now
                if MCP["finishing"].get(name) != p["state"] or marks != (p.get("marks") or {}):
                    raise Refusal(409, code="connect_stale")
            saved, lost = self.mcp_writable()
            servers = {} if lost else dict(saved.get("servers") or {})
            replaced = not lost and mcp_connection(saved, name) is not None
            servers[name] = {"client_id": client["client_id"], "client_secret": client.get("client_secret"),
                             "refresh_token": got["refresh_token"], "token_endpoint": found["token_endpoint"],
                             "issuer": found["issuer"], "resource": found["resource"] or entry["url"],
                             "scopes": list(got["scopes"] or found["scopes"]), "connected_at": int(now()),
                             # this Connect's own id (mcp_sign_in), which every read grant is bound to: no secret
                             "generation": secrets.token_hex(16),
                             "token_kind": token_kind(got["access_token"]),
                             "server": about.get("server"), "tools": list(about.get("tools") or [])}
            if "app" in marks:              # the one site or company that the owner chose, and no reader yet
                servers[name]["account"] = marks.get("account") or ""
            if not got["refresh_token"]:    # this server keeps no refresh token: its access token is the connection
                servers[name].update(access_token=got["access_token"], access_expires_at=int(got["expires_at"]))
            if lost:
                mcp_set_aside()
                saved = {}
            try:
                mcp_store(dict(saved, servers=servers))
            except GoogleKeyError:
                raise google_file_refusal(refusal_words.words("google_file_key")) from None
            mcp_fingerprints(name, got["refresh_token"] or got["access_token"], client.get("client_secret") or "")
            with MCP_LOCK:
                if got["refresh_token"]:
                    MCP["tokens"][name] = {"access_token": got["access_token"], "expires_at": got["expires_at"],
                                           "refresh_sha256": hashlib.sha256(got["refresh_token"].encode()).hexdigest()}
                for part in ("ended", "refused", "failed", "kinds"):    # nothing of the connection before says anything
                    MCP.setdefault(part, {}).pop(name, None)            # of this one, which keeps its own token's kind
                if MCP["problems"].pop(name, None) is not None:
                    changed()
            log("owner", f"connected the MCP server {name}" + (" again" if replaced else "") +
                (f" ({len(about['tools'])} tools)" if about.get("tools") else ""))
            emit(manager_name(), "say", f"[hub] The owner connected the MCP server {name}. An agent that has it gets "
                 f"it in its next task session." + ("" if replaced else team_no_holder_for(f"tool:{name}")))
            return {"name": name, "connected": True, "replaced": replaced, "scopes": servers[name]["scopes"],
                    "server": about.get("server"), "tools": list(about.get("tools") or []),
                    "access_ends": servers[name].get("access_expires_at")}
        return self.ui_command("mcp/finish", read, act, outside=outside)

    def ui_mcp_disconnect(self):
        """POST /ui/mcp/disconnect: remove one server's saved connection. The server itself and the grants in team.json
        stay, so no agent loads it until the owner connects it again. The read grants of a connected app go with the
        connection, which keeps them (read_grant): the next question of the proxy gets no."""
        def read(data):
            self.only(data, ("name",))
            name = data.get("name")
            if not isinstance(name, str) or not MCP_NAME.fullmatch(name):
                raise ValueError("Choose a tool connected to your team.")
            return {"name": name}

        def act(body, _vault=None):
            saved, bad = mcp_saved()
            if bad:
                raise Refusal(409, bad)
            name = body["name"]
            if name in (saved.get("servers") or {}):
                try:
                    mcp_store(dict(saved, servers={k: v for k, v in saved["servers"].items() if k != name}))
                except GoogleKeyError:
                    raise google_file_refusal(refusal_words.words("google_file_key")) from None
            mcp_forget(name)
            log("owner", f"disconnected the MCP server {name}")
            return {"name": name, "connected": False}
        return self.ui_command("mcp/disconnect", read, act, outside=lambda _body: google_vault_ask())

    def ui_mcp_check(self):
        """POST /ui/mcp/check: does one MCP server answer? The owner reads the server's own answer before it saves
        the server, so a typo fails here and not in an agent's session hours later. Nothing is written.

        The server is asked in `read`, before the hub takes its lock: a server that does not answer must not hold
        the whole hub while it times out. A server that does not answer is a 200 with `answers` false, because its
        answer is the result of this call. A command server is asked of the machines that would run its program,
        which waits in the same place and for the same reason.
        """
        got = {}

        def read(data):
            self.only(data, ("name", "server", "agent"))
            name = data.get("name")
            if not isinstance(name, str) or not MCP_NAME.fullmatch(name):
                raise ValueError("name must be 1 to 31 characters a-z 0-9 - that start with a letter")
            who = data.get("agent")
            if who is not None:
                if not isinstance(who, str) or who not in agents():
                    raise ValueError("Choose an agent on your team.")
                if agents()[who].get("role") not in ("worker", "lead"):
                    raise ValueError("agent must be a worker or a lead: an MCP server reaches task sessions only")
            entry = data.get("server")
            new = entry is not None         # a server that the owner is about to save (D33); else the saved one
            if entry is None:
                entry = (TEAM.get("mcp") or {}).get(name)
                if not isinstance(entry, dict):
                    raise Refusal(404, f"no MCP server {name}")
            if secret_hit(json.dumps(entry)):       # before the server is asked, not after it was told
                raise Refusal(422, code="login_as_text")
            refused = binding_mcp_refusal(self.owner_hand(), entry, TEAM, name) if new else None   # A7: no ask
            if refused:
                raise refused
            got["result"] = check_mcp_server(name, entry, who, new)     # ValueError with the reason: its 400
            return {"name": name, "server": entry, "agent": who}

        return self.ui_command("mcp/check", read, lambda body: got["result"])

    def ui_mcp_package(self):
        """POST /ui/mcp/package (owner feature mcp_packages): which version of an npm or PyPI package the owner's next
        program server may take now, and the day as of which its dependencies are taken (mcp_package_lookup). The
        form shows it before Add, and Add writes exactly that. Nothing is written; the registry is read in `read`,
        before the hub takes its lock, as for POST /ui/mcp/check. A registry that does not answer is a 502. Each refusal
        that the form shows has its code (mcp_package_lookup)."""
        got = {}

        def read(data):
            self.only(data, ("registry", "name", "version"))
            registry, name, version = data.get("registry"), data.get("name"), data.get("version")
            if registry not in lifecycle.MCP_REGISTRIES:
                raise ValueError(f"registry must be {' or '.join(lifecycle.MCP_REGISTRIES)}")
            if version is not None and not (isinstance(version, str) and lifecycle.PACKAGE_VERSION.fullmatch(version)):
                raise ValueError("version must be one exact version, such as 1.2.3, or left out")
            got["result"] = mcp_package_lookup(registry, name, version)
            return {"registry": registry, "name": name, "version": version}

        return self.ui_command("mcp/package", read, lambda body: got["result"])

    def ui_mcp_find(self):
        """POST /ui/mcp/find (owner feature mcp_find): Find a server, over the official MCP Registry
        (mcp_registry_find). Nothing is written; the registry is read before the hub takes its lock."""
        got = {}

        def read(data):
            self.only(data, ("words",))
            words = data.get("words")
            if not isinstance(words, str) or not MCP_FIND_WORDS.fullmatch(words.strip()):
                raise ValueError("words must be 1 to 60 letters, digits, spaces or . _ @ / -")
            got["result"] = mcp_registry_find(words.strip())        # a Refusal 502 with its code, or the servers
            return {"words": words.strip()}

        return self.ui_command("mcp/find", read, lambda body: got["result"],
                               keep=lambda result: {"servers": len(result["servers"]), "more": result["more"]})

    def ui_google_connect(self):
        """POST /ui/google/connect: a new pending Connect, which takes the place of the earlier one. It uses
        Founderizer's own Google client, whose ID the release brings (google.CLIENT) and whose secret founderizer.com
        gives, so it takes no client: a customer has no client file, and no app sends one. A hub whose release has none
        uses its own client of the file, as before."""
        def read(data):
            self.binding_connect_hand("a Google sign-in", tool=True)       # Door's row A6
            self.only(data, ("redirect_uri", "account", "service"))
            uri, service = data.get("redirect_uri"), data.get("service")
            if service is not None and service not in GOOGLE_LEVELS:
                raise ValueError("service must be drive or gmail")
            port = GOOGLE_REDIRECT.fullmatch(uri) if isinstance(uri, str) else None
            if not port or not 1024 <= int(port.group(1)) <= 65535:
                raise ValueError("redirect_uri must be http://127.0.0.1:<port>/ with a port from 1024 to 65535")
            account = None if data.get("account") is None else self.google_account_field(data["account"])
            return {"redirect_uri": uri, "account": account, "service": service}

        def client_of(saved, bad):
            # The finish could not write it: say so before the owner signs in at Google. A file that its key no longer
            # opens is lost already, and the finish sets it aside and starts a new one (GOOGLE_LOST).
            if bad and bad != GOOGLE_LOST:
                raise google_file_refusal(bad)
            unready = google_key_ready()    # the key that the finish seals with, before the owner signs in at Google
            if unready:
                raise google_file_refusal(unready)
            client, kind = google_connect_client(saved)
            if not client:
                raise Refusal(409, code="google_no_client")
            return client, kind

        def outside(body):
            """The secret of Founderizer's app from founderizer.com when the hub has none yet: a call over the network,
            so it does not hold LOCK (a slow site would stop every other request of the hub)."""
            google_vault_ask()              # the central vault's key of the file, before the key check of client_of
            client, _ = client_of(*google_saved())
            try:
                return google_secret_of(client)["client_secret"]
            except google.GoogleError as e:     # its text names founderizer.com and never holds a secret
                log("owner", f"a Google Connect got no secret of Founderizer's app: {e}")
                raise Refusal(502, code="google_no_secret") from None

        def act(body, secret):
            saved, bad = google_saved()
            client, kind = client_of(saved, bad)
            client = dict(client, client_secret=client["client_secret"] or secret)
            # One service asks Google for that service's permission only; Google keeps what the account granted before
            # to the same project (include_granted_scopes). An account whose token another client made (Founderizer's
            # of an earlier release, or an own client of an older file) granted nothing to this project yet, so the
            # Connect asks for every service that such an account in the file has, also when it names another account:
            # the owner can choose any account on Google's page. So a Connect of Gmail does not drop an account's Drive.
            entries = [e for e in (saved.get("accounts") or {}).values() if isinstance(e, dict) and e.get("refresh_token")]
            had = {s for e in entries
                   if (google_client_of(saved, e) or {}).get("client_id") != client["client_id"]
                   for s in google_scopes(e)}
            scopes = [s for s in google.SCOPES if not body["service"] or s.rsplit("/", 1)[-1] in
                      had | {GOOGLE_SCOPES[body["service"]]}]
            verifier, challenge = google.pkce()
            state, ends = secrets.token_urlsafe(32), now() + GOOGLE_PENDING
            # revokes: the revokes of each account that started and ended so far, which the finish compares. A revoke
            # after the owner's consent at Google, and before the finish, can end the grant that the consent gave.
            with GOOGLE_LOCK:
                GOOGLE["pending"] = {"state": state, "verifier": verifier, "redirect_uri": body["redirect_uri"],
                                     "client": client, "kind": kind, "service": body["service"], "expires_at": ends,
                                     "revokes": (dict(GOOGLE["revokes"]), dict(GOOGLE["revoked"]))}
            log("owner", "started a Google Connect" + (f" of {GOOGLE_NAMES[body['service']]}" if body["service"] else "") +
                (f" for {body['account']}" if body["account"] else "") + f" with the {kind} client")
            # app: whose Google app this Connect signs in to. verified: whether Google verified Founderizer's app, so
            # that the app knows that Google's warning page can come (UI-API.md 1.185); None for an own client, whose
            # state the hub does not know. (The command fields have a "client" of their own: the caller's label.)
            return {"url": google.consent_url(client["client_id"], body["redirect_uri"], state, challenge,
                                              login_hint=body["account"], scopes=scopes),
                    "state": state, "expires_at": ends, "app": kind,
                    "verified": bool(getattr(google, "VERIFIED", False)) if kind == "founderizer" else None}
        return self.ui_command("google/connect", read, act, outside=outside)

    def ui_google_finish(self):
        """POST /ui/google/finish: the code of the pending Connect for the account's refresh token, which the hub keeps
        in its Google file only. The command receipt keeps only the SHA-256 of the state and of the code."""
        made = {}

        def read(data):
            self.binding_connect_hand("a Google sign-in", tool=True)       # Door's row A6
            self.only(data, ("state", "code"))
            state, code = data.get("state"), data.get("code")
            if not (isinstance(state, str) and GOOGLE_PAGE.fullmatch(state)) or \
                    not (isinstance(code, str) and GOOGLE_PAGE.fullmatch(code)):
                raise ValueError("state and code must be the texts of Google's answer")
            made.update(state=state, code=code)
            return {"state_sha256": hashlib.sha256(state.encode()).hexdigest(),
                    "code_sha256": hashlib.sha256(code.encode()).hexdigest()}

        def outside(body):
            """Google's calls of the finish, which hold no LOCK (a slow Google or founderizer.com would stop every other
            request of the hub): the pending Connect, the exchange of its code, and the account's email."""
            google_vault_ask()
            bad = google_saved()[1]
            # A write would lose the other accounts of a file that the hub cannot read; those of a file that its key no
            # longer opens are lost already (GOOGLE_LOST).
            bad = bad if bad and bad != GOOGLE_LOST else google_key_ready()     # and the key that the write seals with
            if bad:
                raise google_file_refusal(bad)
            with GOOGLE_LOCK:
                p = GOOGLE["pending"]
                if not p or p["expires_at"] < now() or not hmac.compare_digest(p["state"], made["state"]):
                    raise Refusal(409, code="connect_stale")
                GOOGLE["pending"] = None
            client = p["client"]
            if p.get("kind") == "founderizer":     # a call took a new secret since the Connect started: that one
                held = (google_release_client(google_saved()[0]) or {}).get("client_secret")
                client = dict(client, client_secret=held or client["client_secret"])
            try:
                try:
                    got = google.exchange(client["client_id"], client["client_secret"], made["code"], p["verifier"],
                                          p["redirect_uri"])
                except google.GoogleError as e:
                    fresh = google_secret_again(client) if p.get("kind") == "founderizer" and \
                        e.reason == "invalid_client" else None
                    if not fresh:
                        raise
                    # Founderizer changed its secret: one more try with the new one. OAuth has Google check the client
                    # before the code, so the code should still be unused; if Google spent it, this try answers
                    # invalid_grant, and the owner starts Connect again.
                    refused, client = client["client_secret"], fresh
                    try:
                        got = google.exchange(client["client_id"], client["client_secret"], made["code"],
                                              p["verifier"], p["redirect_uri"])
                    except google.GoogleError as again:
                        google_took(client, refused, again)
                        raise
                    google_took(client, refused)
                email = google.account_email(got["access_token"]).lower()
            except google.GoogleError as e:
                log("owner", f"Google refused a Connect: {google_why(e)}")
                raise Refusal(502, code="google_refused", names={"reason": google_why(e)}) from None
            return {"pending": p, "client": client, "got": got, "email": email}

        @login_change("Google connect")         # one change, also when the secret of the app is a new one too
        def act(body, done):
            p, client, got, email = done["pending"], done["client"], done["got"], done["email"]
            saved, bad = google_saved()
            if bad and bad != GOOGLE_LOST:  # the file went bad meanwhile: nothing is written; the owner connects again
                raise google_file_refusal(bad)
            with GOOGLE_LOCK:       # a revoke since the Connect started can end the whole grant, this token's too
                started, ended = (counts.get(email, 0) for counts in p["revokes"])
                if GOOGLE["revokes"].get(email, 0) != started or started != ended:
                    raise Refusal(409, code="google_revoked_during")
            accounts = dict(saved.get("accounts") or {})
            replaced = google_entry(saved, email) is not None
            # The scopes that this fleet keeps: the service that its Connect named (both when it named none), and what
            # this account's own entry here had. Google gives the token every scope that the person granted to the
            # client, also at another fleet (include_granted_scopes), and a Connect can ask for more than its service
            # (the services of another client's accounts, before Google says who signs in): neither is this fleet's.
            old = google_entry(saved, email)
            asked = {GOOGLE_SCOPES[p["service"]]} if p.get("service") else {x.rsplit("/", 1)[-1] for x in google.SCOPES}
            asked |= set(google_scopes(old))
            got["scopes"] = [x for x in got["scopes"] if isinstance(x, str) and x.rsplit("/", 1)[-1] in asked]
            if not got["scopes"]:   # the owner unticked the service, and allowed another one that this Connect asked for
                log("owner", f"a Google Connect of {email} got no permission that it is for: nothing changed")
                raise Refusal(502, code="google_refused", names={"reason": "access_denied"})    # OAuth's word for it
            # client_id: the client that made this refresh token, the only one that can refresh it. The top of the
            # file (an own client, where there is one) stays as it is, for the accounts that it made. The old token
            # of a replaced entry is not revoked: within one project, Google revokes the account's whole grant to it,
            # the new token included. An old token of another project (Founderizer's client of an earlier release, or
            # an own client) stays valid at Google until it is unused for six months, or until the owner removes that
            # app in his Google account: its revoke would end the account's grant in every other fleet that connected
            # it with that client, and nobody there has asked for that.
            accounts[email] = {"refresh_token": got["refresh_token"], "connected_at": int(now()),
                               "scopes": list(got["scopes"]), "client_id": client["client_id"]}
            top = {k: v for k, v in saved.items() if k != "accounts"}
            # A revoke that waits for this account (google_revokes) in this client's project would end the new token
            # too: it goes, and its old token stays valid at Google as a replaced entry's does. One of another project
            # (another client's) stays for the hub's next try.
            top = google_with_revokes(top, [x for x in google_revokes(saved) if x["account"] != email or
                                            not google_same_project(x, client["client_id"])])
            if p.get("kind") == "founderizer":     # Founderizer's secret stays in the file: no fetch at each restart
                # The secret that the hub holds now: the one that this finish used, or a newer one that a call took
                # meanwhile, which an older one of this finish must not replace.
                held = (google_release_client(saved) or {}).get("client_secret") or client["client_secret"]
                top["clients"] = dict(top.get("clients") if isinstance(top.get("clients"), dict) else {},
                                      **{client["client_id"]: held})
                if held != client["client_secret"]:
                    google_fingerprints("", None, held)
            unready = google_key_ready()     # the key, before the write and before a lost file goes aside
            if unready:
                raise google_file_refusal(unready)
            if bad:                 # GOOGLE_LOST: what the file held went with its key, and this one starts anew
                google_set_aside()
            try:
                google_store(dict(top, accounts=accounts))
            except GoogleKeyError:          # the key went in the moment since its check: nothing was written
                raise google_file_refusal(refusal_words.words("google_file_key")) from None
            google_fingerprints(email, got["refresh_token"], client["client_secret"])
            with GOOGLE_LOCK:
                GOOGLE["tokens"].pop(email, None)
                GOOGLE["problems"].pop(email, None)
                GOOGLE["problem_for"].pop(email, None)
            changed()
            log("owner", f"connected the Google account {email}" + (" again" if replaced else ""))
            # each service that this Connect adds to the account says the next step once (team_no_holder_words),
            # with that service alone; a reconnect that adds none repeats nothing
            had = google_scopes(old) if old else []
            gives = [f"{s}:{email}" for s, short in GOOGLE_SCOPES.items()
                     if short in google_scopes(accounts[email]) and short not in had]
            emit(manager_name(), "say", f"[hub] The owner connected the Google account {email}." +
                 (team_no_holder_words(gives) if gives else ""))
            # dropped: the services that the replaced entry had and the new token has not (an account that moved from
            # another client, whose owner allowed one service only): each one needs a Connect of its own.
            old = google_scopes(google_entry(saved, email)) if replaced else []
            dropped = sorted(s for s, short in GOOGLE_SCOPES.items()
                             if short in old and short not in google_scopes(accounts[email]))
            return {"email": email, "scopes": google_scopes(accounts[email]), "connected": True, "replaced": replaced,
                    "dropped": dropped}
        return self.ui_command("google/finish", read, act, outside=outside)

    def ui_google_disconnect(self):
        """POST /ui/google/disconnect: revoke one account's refresh token at Google and remove its entry. The client
        and the grants in team.json stay. A token whose revoke Google did not confirm waits in the file for the hub's
        next try (google_revoke_again)."""
        def read(data):
            self.only(data, ("account",))
            return {"account": self.google_account_field(data.get("account"))}

        def ended(account):
            with GOOGLE_LOCK:
                GOOGLE["revoked"][account] = GOOGLE["revoked"].get(account, 0) + 1

        def outside(body):
            """Google's revoke, which holds no LOCK (a slow Google would stop every other request of the hub). The
            count of this Disconnect starts with its read of the file, under LOCK, so both come wholly before a
            finish's check and write (also under LOCK) or wholly after them; and the count ends after this
            Disconnect's write (act). So a finish of the same account that overlaps it in any way writes no account
            (GOOGLE_REVOKED), as the revoke can end the whole grant, a token that such a finish got too; and no
            finish can write the entry that this Disconnect then removes."""
            account, counted = body["account"], False
            google_vault_ask()
            try:
                with LOCK:
                    with GOOGLE_LOCK:
                        GOOGLE["revokes"][account] = GOOGLE["revokes"].get(account, 0) + 1
                        counted = True
                    saved, bad = google_saved()
                bad = bad or google_key_ready()     # the key that the entry's removal seals with, before the revoke
                if bad:             # nothing was revoked
                    raise google_file_refusal(bad)
                entry = google_entry(saved, account)
                if not entry:
                    return False
                try:
                    google.revoke(entry["refresh_token"])
                    return True
                except google.GoogleError as e:
                    if google_revoke_ended(e):      # the token was no longer valid: nothing is left to revoke
                        return True
                    log("owner", f"Google did not confirm the revoke of {account}: {google_why(e)}")
                    return False
            except BaseException:
                if counted:
                    ended(account)
                raise

        def act(body, revoked):
            account, waits = body["account"], False
            try:
                with GOOGLE_LOCK:   # dropped whatever the file says: the Disconnect means it goes
                    GOOGLE["tokens"].pop(account, None)
                saved, bad = google_saved()
                if bad:             # the entry stays, with its token, until a Disconnect or a Connect of the account
                    raise google_file_refusal(bad)
                entry = (saved.get("accounts") or {}).get(account)
                if entry is not None:
                    # A token whose revoke Google did not confirm waits in the file (google_revokes), sealed as the
                    # entry was, and the hub tries its revoke again until Google confirms it (google_revoke_again):
                    # the grant at Google can still stand, and this is the hub's only copy of the token.
                    left, waiting = google_entry(saved, account), google_revokes(saved)
                    if left and not revoked:
                        waiting.append({"account": account, "refresh_token": left["refresh_token"],
                                        "client_id": google_client_id(saved, left)})
                        waits = True
                    try:
                        google_store(google_with_revokes(
                            dict(saved, accounts={k: v for k, v in saved["accounts"].items() if k != account}), waiting))
                    except GoogleKeyError:  # the entry stays, with its token, until a Disconnect that can write
                        raise google_file_refusal(refusal_words.words("google_file_key")) from None
            finally:
                ended(account)
            log("owner", f"disconnected the Google account {account}" +
                ("; Google did not confirm the revoke, and the hub keeps the token only to try it again"
                 if waits else "" if revoked else "; Google did not confirm a revoke"))
            return {"account": account, "revoked": revoked, "connected": False}
        return self.ui_command("google/disconnect", read, act, outside=outside)

    def google_file(self, token):
        """GET and POST /google/file/<token> (owner feature google): one use of a one-time download or upload link.
        The token is the right to use it: no owner key and no agent key. 404 for an unknown, a used or an old token,
        and when its task ended or its attempt changed."""
        kind = {"GET": "download", "POST": "upload"}.get(self.command)
        here = self.link_here(GOOGLE["links"].get(token))       # before the lock, and before the link is taken
        with GOOGLE_LOCK:
            link = GOOGLE["links"].get(token) if here else None
            if link and link["kind"] == kind:
                del GOOGLE["links"][token]          # one use
                if kind == "upload":
                    GOOGLE["taken"].add(tuple(link["command"][:2]))      # google_link_unused
            else:
                link = None
        t = q1("SELECT state, attempt FROM tasks WHERE id=?", (link["task"],)) if link else None
        if not t or link["ends"] < now() or t["state"] in TERMINAL or t["attempt"] != link["attempt"]:
            return self.send(404, "This link is not valid: it was used, it ended, or its task ended.\n",
                             "text/plain; charset=utf-8")
        return self.google_download(link) if kind == "download" else self.google_upload(link)

    def google_download(self, link):
        """The file from Google, read and sent in parts (a Drive file), or the bytes of a Gmail attachment. Drive does
        not always give the length of a file, so its parts go in chunks (HTTP/1.1), and a read or a write that breaks
        sends no last chunk: the client reads a cut file as cut, where before the end of the connection ended the file,
        and a write that a slow client held past Handler.timeout gave a cut file that read as whole, for a link that
        was used. Google's answer that ends before the length that it gave is a break too: http.client then reads no
        more bytes and raises nothing. A client of HTTP/1.0 takes no chunks: it gets Google's length when Google gave
        one, so a cut file reads as cut whatever ends it; with none, the end of the connection ends its file, so from
        the head on each end of that connection is a reset (SO_LINGER 0) until the whole file went. A break in the
        handler resets it at once, and so does the close of the socket by an exec or the end of the process, which
        a planned restart can bring while the file goes (calls_drained ends after DRAIN_MOST), and no step of the
        handler sees."""
        plain, size, account = "text/plain; charset=utf-8", 0, link["account"]
        try:
            if "message_id" in link:
                data = google.gmail_attachment(google_access(account, "gmail"), link["message_id"],
                                               link["attachment_id"])
                response, ctype = None, "application/octet-stream"
            else:
                if drive_grant(link["agent"])[0] != account:        # changed meanwhile
                    return self.send(403, "Your Drive account does not allow this download now. Ask your "
                                          "requester.\n", plain)
                access = google_access(account, "drive")
                try:        # the same check as the tool's, at the use of the link: the grant can have changed
                    f = drive_get(link["agent"], account, access, link["file"]["id"], "read")
                except ToolError as e:
                    return self.send(403, f"Not downloaded: {e}\n", plain)
                response, ctype, _ = google.drive_download(access, f)
        except ToolError as e:
            return self.send(502, f"Not downloaded: {e}\n", plain)
        except google.GoogleError as e:
            return self.send(502, f"Not downloaded: {google_why(e)}.\n", plain)
        headers = {"Content-Disposition": f'attachment; filename="{link["name"]}"', "Cache-Control": "no-store"}
        where = f"{link['name']} of {account} for {tref(link['task'])}"
        if response is None:
            self.send(200, data, ctype, headers)
            size = len(data)
        else:
            with contextlib.closing(response):
                chunked = self.request_version not in ("HTTP/0.9", "HTTP/1.0")
                length = getattr(response, "length", None)      # Google's Content-Length, as http.client read it
                sized = self.request_version == "HTTP/1.0" and isinstance(length, int) and length >= 0
                self.send_response(200)
                for k, v in dict(headers, **{"Content-Type": ctype or "application/octet-stream",
                                             "Connection": "close"},
                                 **({"Transfer-Encoding": "chunked"} if chunked else
                                    {"Content-Length": str(length)} if sized else {})).items():
                    self.send_header(k, v)
                self.close_connection = True
                cut_resets = not chunked and not sized      # only the end of the connection ends this file
                try:
                    if cut_resets:      # before the head: an end after it and before the whole file is a reset
                        self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    self.end_headers()
                    for part in iter(lambda: response.read(65536), b""):
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part) if chunked else part)
                        size += len(part)
                    left = getattr(response, "length", None)        # the bytes of its Content-Length still to come
                    if isinstance(left, int) and left > 0:
                        raise ConnectionError(f"Google's answer ended {left} bytes before its length")
                    if chunked:
                        self.wfile.write(b"0\r\n\r\n")
                    if cut_resets:      # the whole file went: the end of the connection now ends it (FIN)
                        self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 0, 0))
                except Exception:
                    if not chunked:     # a reset, at once: shutdown_request would end the connection first (FIN)
                        with contextlib.suppress(OSError):
                            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                            self.connection.close()
                            self.rfile.close()          # the socket's last file: the socket closes with it
                    log(link["agent"], f"google download {where} broke after {size} bytes")
                    return
        log(link["agent"], f"google download {where}: {size} bytes")

    def google_upload(self, link):
        """The write of the drive_write call that made the link, with the bytes of this request. The receipt of its
        request_id keeps the result."""
        plain, data, command, agent = "text/plain; charset=utf-8", self.body(), link["command"], link["agent"]
        account = link["account"]
        if google_secret_in(data):
            log(agent, f"BLOCKED an upload for {tref(link['task'])} that held a login")
            google_end(command, {"state": "failed", "text": GOOGLE_SECRET_FILE})
            return self.send(422, GOOGLE_SECRET_FILE + "\n", plain)
        if drive_grant(agent)[0] != account:      # changed meanwhile
            text = google_end(command, {"state": "failed", "text": "Your Drive account or level does not allow this "
                                                                   "write now. Ask your requester."})
            return self.send(403, text + "\n", plain)
        try:
            access = google_access(account, "drive")
        except ToolError as e:
            return self.send(502, google_end(command, {"state": "failed", "text": f"Not saved: {e}"}) + "\n", plain)
        try:        # the tool's check again at the use of the link (drive_get): the grant can have changed meanwhile
            if link["file"]:
                drive_get(agent, account, access, link["file"]["id"], "write")
            else:
                drive_shared(drive_target(agent, account, access, link["folder"]))
        except ToolError as e:
            text = google_end(command, {"state": "failed", "text": f"Not saved: {e}"})
            return self.send(403, text + "\n", plain)
        google_end(command, {"state": "started"})
        try:
            if link["file"]:
                r = google.drive_update(access, link["file"], data, link["file"].get("mime") or "application/octet-stream")
            else:
                r = google.drive_create(access, "file", link["name"], folder=link["folder"], data=data)
        except google.GoogleError as e:
            if e.unknown:
                google_end(command, {"state": "unknown"})
                return self.send(502, GOOGLE_UNKNOWN + "\n", plain)
            return self.send(502, google_end(command, {"state": "failed", "text": f"Not saved: {google_why(e)}."}) + "\n",
                             plain)
        text = google_end(command, {"state": "done", "text": ("Changed the content of " if link["file"] else
                                                              "Made the file ") + drive_named(r, account)})
        log(agent, f"google upload to {account} for {tref(link['task'])}: {len(data)} bytes")
        return self.send(200, text + "\n", plain)

    def ui_secret_salts(self, query):
        """GET /ui/secrets/salts (owner feature secrets): the salts for the fingerprints of one login reference, as a
        vault gets them for a job. A salt is no secret, and it gives no part of a login."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            ref = self.login_reference(query.get("login"))
        except ValueError as e:
            return self.json(400, refusal_body(e))
        with LOCK:
            salts = {k: fingerprint_salt(fingerprint_label(ref, k)) for k in ("password", "totp")}
        return self.json(200, dict(salts, login=ref), {"Cache-Control": "no-store"})

    def ui_secret_same(self, query):
        """GET /ui/secrets/same (owner feature secret_compare): whether the value whose salted fingerprints the owner's
        app made, with the salts of one login reference (GET /ui/secrets/salts), is the value that the hub holds the
        fingerprints of under that reference. The import page asks it for an item of an export file whose title the
        fleet's list has already. No value, salt or stored fingerprint goes out, and nothing is written."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            ref = self.login_reference(query.get("login"))
            items = fingerprint_words(query.get("fingerprints"))
        except ValueError as e:
            return self.json(400, refusal_body(e))
        with LOCK:
            same = fingerprints_same(ref, items)
        return self.json(200, {"login": ref, "same": same}, {"Cache-Control": "no-store"})

    def ui_secret_fingerprints(self):
        """POST /ui/secrets/fingerprints (owner feature secrets): salted fingerprints of a login that the owner added,
        so that the hub blocks and masks its values in texts from the start. No value, salt or label comes in."""
        def read(data):
            if set(data) - {"request_id", "db", "login", "fingerprints"}:
                raise ValueError("Send only the sign-in and verification details.")
            if not fingerprint_items(data.get("fingerprints")):
                raise ValueError("fingerprints: one to three items, at most one password and two totp, each "
                                 "{kind, hash (64 lowercase hex), len (8 or more)}")
            return {"login": self.login_reference(data.get("login")),
                    "fingerprints": [{k: x[k] for k in ("kind", "hash", "len")} for x in data["fingerprints"]]}

        def act(body):
            stored, known = register_fingerprints(body["login"], body["fingerprints"])
            log("owner", f"registered {stored} new fingerprint(s) for {body['login']}")
            return {"login": body["login"], "stored": stored, "known": known}
        return self.ui_command("secrets/fingerprints", read, act)

    def ui_secret_add(self):
        """POST /ui/secrets/add (owner feature secrets): after the owner's vault made an item, its fingerprints and its
        catalog entry in one command. A login's title is "host · user name"; an API key's title is its variable name.
        No value, salt or base comes in. Refused (503) unless the central vault answers and holds the owner's recovery
        key, because the central vault is the one way a value reaches a server (central_refusal)."""
        def read(data):
            refused = central_refusal()
            if refused:
                raise Refusal(503, refused)
            return self.secret_fields({k: v for k, v in data.items() if k not in ("request_id", "db")})
        return self.ui_command("secrets/add", read, save_secret, unlocked=True)

    def secret_fields(self, data):
        """The checked fields of one catalog entry with its fingerprints, as POST /ui/secrets/add takes it and each entry
        of POST /ui/secrets/import: {login, title, kind, env, fingerprints} and an optional address (feature key_table),
        so that the two have one rule. Raises ValueError with the reason.

        address: the key's address as the owner gave it (Add secret's Service address, a request's site on its card,
        an import row's address). Only the name of the row of the table of well-known services that it selects comes
        out, as `row` (lifecycle.key_table_row), or None: the hub keeps nothing else of an address and logs none, and the
        command that it keeps (command_run) holds that name and not the address."""
        if not isinstance(data, dict):
            raise ValueError("an entry is an object of login, title, kind, env and fingerprints")
        extra = sorted(set(data) - {"login", "title", "kind", "env", "fingerprints", "address"})
        if extra:
            raise ValueError(f"unknown field {extra[0]}")
        title, kind, env = data.get("title"), data.get("kind"), data.get("env")
        if not (isinstance(title, str) and "\n" not in title and 1 <= len(title.strip()) <= 60):
            raise ValueError("title must be one line of 1 to 60 characters")
        if kind not in SECRET_KINDS:
            raise ValueError("kind must be login or api_key")
        if (kind == "api_key") != (env is not None) or (env is not None and not env_name(env)):
            raise ValueError("an API key has env, a variable name of A-Z 0-9 _ that starts with a letter, at most 60 "
                             "characters and not one that a session sets itself; a login has none")
        prints = data.get("fingerprints") or []
        if prints and not fingerprint_items(prints):
            raise ValueError("fingerprints: up to three items, at most one password and two totp, each "
                             "{kind, hash (64 lowercase hex), len (8 or more)}")
        address = data.get("address")
        if address is not None and not isinstance(address, str):
            raise ValueError("address is the key's address as the owner gave it, a string")
        # A login's address, an empty one and one that no row takes give no row, and never a refusal: an import sends
        # each row's address, and a long sign-in address must not keep a login out of the list.
        return {"login": self.login_reference(data.get("login")), "title": title.strip(), "kind": kind, "env": env,
                "fingerprints": [{k: x[k] for k in ("kind", "hash", "len")} for x in prints],
                "row": lifecycle.key_table_row(address) if kind == "api_key" and address else None}

    def ui_secret_import(self):
        """POST /ui/secrets/import (owner feature secrets_import): the hub step of an import of many items, in one command
        and one commit (save_secrets). {secrets: [entry, ...]}: 1 to SECRETS_IMPORT_MAX entries of POST
        /ui/secrets/add's shape. An entry that is not valid, or whose reference is in the list twice, gets its own answer
        and stops no other one. Refused (503) as POST /ui/secrets/add is, when the central vault cannot take values."""
        def read(data):
            refused = central_refusal()
            if refused:
                raise Refusal(503, refused)
            extra = sorted(set(data) - {"request_id", "db", "secrets"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            items = data.get("secrets")
            if not isinstance(items, list) or not 1 <= len(items) <= SECRETS_IMPORT_MAX:
                raise ValueError(f"secrets must be a list of 1 to {SECRETS_IMPORT_MAX} entries")
            entries, seen = [], set()
            for item in items:
                said = item.get("login") if isinstance(item, dict) else None
                try:
                    entry = self.secret_fields(item)
                except ValueError as e:
                    entries.append({"login": said.lower() if isinstance(said, str) and BWS_REF.fullmatch(said.lower())
                                    else None, "error": str(e), "status": 400})
                    continue
                if entry["login"] in seen:
                    entries.append({"login": entry["login"], "error": "this reference is in the list twice", "status": 400})
                    continue
                seen.add(entry["login"])
                entries.append(entry)
            # A title or a variable that holds a value: the hub's registered ones, or one of this list's own values,
            # whatever their order (a login whose user name is an API key of the same export). Each one gets its own
            # answer before the command is checked and kept whole (command_run), so no record holds the value.
            with LOCK:          # fingerprint_salt writes the hub's fingerprint key the first time
                own = [(fingerprint_salt(fingerprint_label(e["login"], x["kind"])), x["hash"], x["len"])
                       for e in entries if "error" not in e for x in e["fingerprints"]]
            for n, e in enumerate(entries):
                if "error" not in e and (secret_hit(e["title"], e["env"] or "") or holds_value(e["title"], own)
                                         or holds_value(e["env"], own)):
                    entries[n] = {"login": e["login"], "error": "You can't send saved sign-in details as text.",
                                  "status": 422}
            return {"secrets": entries}
        return self.ui_command("secrets/import", read, save_secrets, limit=SECRETS_IMPORT_MAX * 2048, unlocked=True)

    def ui_need_secret(self, need_id):
        """POST /ui/needs/<id>/secret (owner feature secret_requests): the answer of one request_secret, from the app's
        secure form once the value is in the vault and registered: login, the reference of the secret that answers
        it, or decline, with the owner's own words or none. No value comes in, and the words that reach the agent
        are the hub's own (answer_secret). Owner feature secret_notes: with login, note is the secret's note as the
        card shows it at the save. Owner feature secret_clarify: clarify, the owner's words about the request in place
        of an answer, which close it and go to the agent that asked."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "login", "decline", "clarify", "note", "public_key",
                                         "store_writer"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            login, decline, clarify = data.get("login"), data.get("decline"), data.get("clarify")
            writer = data.get("store_writer")
            if sum(x is not None for x in (login, decline, clarify, writer)) != 1:
                raise ValueError("send login, the reference of the secret that answers this request, or decline, or "
                                 "clarify, the owner's words about the request")
            if decline is not None and not (isinstance(decline, str) and len(decline) <= SECRET_DECLINE_MAX
                                            and not any(c in decline for c in "\r\n")):
                raise ValueError(f"decline is one line of at most {SECRET_DECLINE_MAX} characters, or empty")
            if clarify is not None and not (isinstance(clarify, str) and 1 <= len(clarify.strip()) <= SECRET_CLARIFY_MAX):
                raise ValueError(f"clarify is the owner's words about the request, 1 to {SECRET_CLARIFY_MAX} characters")
            if "note" in data and (login is None or not isinstance(data["note"], str)):
                raise ValueError("note is the note of the secret that answers the request, a string: it comes with "
                                 "login")
            # The door's stage B: only the owner's Mac writes a store, and makes a key pair for one
            public = data.get("public_key")
            if (writer is not None or public is not None) and self.request_device() is not None:
                raise store_refusal("mac_only", "A key for a cluster's store needs the signature of the owner key on "
                                                "the Mac. Save it in Founderizer on the Mac.")
            if writer is not None and not (isinstance(writer, dict) and set(writer) == {"project"} and isinstance(
                    writer["project"], str) and STORE_UUID.fullmatch(writer["project"])):
                raise ValueError("store_writer is {project}: the project that the writer key writes, a UUID in lower "
                                 "case")
            if public is not None and (login is None or store_public_half(public) is None):
                raise ValueError("public_key is the public half of the key pair that the Mac made, a PEM of RSA-2048 "
                                 "in lines of 64: it comes with login")
            if "note" in data:
                # A phone saves no secret, so its card has no note: a phone's key sends none (DEVICE_NEED gives it this
                # route). Its words about a request come from here since owner API 1.252 (secret_clarify_phone): the
                # iPhone's card has the link too, and holds text that looks like a key before it goes, as the Mac's.
                phone = owner_device_class(self.ui_device) not in TEAM_PRESS_CLIENTS    # as ui_allowed checked it
                if phone:
                    raise ValueError("note comes from Founderizer on the Mac or a PC")
            body = {"need": need_id, "login": self.login_reference(login) if login is not None else None,
                    "decline": decline.strip() if decline is not None else None}
            # The two fields of owner API 1.249 are in the body only when they came, so that the record of a command
            # of an app before it stays as it was. A registered login in either one is command_run's refusal.
            if clarify is not None:
                body["clarify"] = clarify.strip()
            if writer is not None:
                body["store_writer"] = writer
            if public is not None:
                body["public_key"] = store_public_half(public)
            if "note" in data:
                # as the card showed it, made plain; one that is over the most then is cut, because the value is in
                # the vault already and the note must refuse no answer (answer_note)
                body["note"] = note_clean(note_clean(data["note"][:8 * SECRET_NOTE_MAX])[:SECRET_NOTE_MAX])
            return body

        def act(body):
            # the hand of the answer (request_hand): the enrolled device that sent it, and its session, which
            # ui_command checked (Fable's second check of 20 November 2026: a phone's clarify read [owner via program])
            return answer_secret(body, str(self.form()["request_id"]).lower(),
                                 self.headers.get("X-Fleet-Client", "").strip(), owner_device_class(self.ui_device),
                                 (self.headers.get("X-Fleet-Session") or "").strip() or None,
                                 owner_place(self.ui_device))
        return self.ui_command(f"needs/{need_id}/secret", read, act, kit=True)

    def ui_secret_grant(self):
        """POST /ui/secrets/grant (owner feature secrets): one agent's grant of one secret: use, read or null."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "login", "agent", "grant"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            if not isinstance(data.get("agent"), str) or not AGENT_NAME.match(data["agent"]):
                raise ValueError("Enter an agent’s name.")
            if "grant" not in data or data["grant"] not in ("use", "read", None):
                raise ValueError("grant must be use, read or null")
            return {"login": self.login_reference(data.get("login")), "agent": data["agent"], "grant": data["grant"]}
        # the door's grant drops its unfetched copies after the commit: a fetch between the two must not come
        return self.ui_command("secrets/grant", read, save_grant, unlocked=lambda body: body["agent"] != "door")

    def ui_vault(self, query):
        """GET /ui/vault (owner feature central_vault; served without it too, because the app needs `fleet` to install
        a central vault at all): what vault_view says. It reads what the timers read and never asks the central vault
        itself."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            view = vault_view()
        return self.json(200, dict(view, db=kv_get("db_id")), {"Cache-Control": "no-store"})

    def ui_vault_kept(self, query):
        """GET /ui/vault/kept (owner feature kept_logins, design B1 of backlog 25): {db, kept_logins}, the secrets that a
        restore of an older copy kept out of removal, or that the catalog of these records never had, and that the
        central vault held at the reconciler's last read (kept_shown), or {"state": "unreadable"} as kept_logins when
        the hub cannot trust its list. It never asks the central vault itself."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        return self.json(200, {"db": kv_get("db_id"), "kept_logins": kept_shown(CFG.get("db_path"))},
                         {"Cache-Control": "no-store"})

    def kept_body(self, data):
        """The body of POST /ui/vault/kept/put-back and /delete: {request_id, db, login}."""
        extra = sorted(set(data) - {"request_id", "db", "login"})
        if extra:
            raise ValueError(f"unknown field {extra[0]}")
        return {"login": self.login_reference(data.get("login"))}

    def ui_vault_kept_put_back(self):
        """POST /ui/vault/kept/put-back (owner feature kept_logins): kept_put_back. The owner's app then signs the
        secret into the pool itself."""
        return self.ui_command("vault/kept/put-back", self.kept_body, kept_put_back, kit=True)

    def ui_vault_kept_delete(self):
        """POST /ui/vault/kept/delete (owner feature kept_logins): Delete for good, kept_delete."""
        return self.ui_command("vault/kept/delete", self.kept_body, kept_delete)

    def ui_door(self, query):
        """GET /ui/door (owner feature door_setup): what door_view says, for the app's round that keeps the door."""
        if not self.ui_allowed():
            return
        if query.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        if query.get("renew") == "form":     # plan 13, item 4: this Mac app's GitHub App rows take the App's new key
            DOOR_RENEW["form"] = now()
        if query.get("early") == "1":       # this Mac app starts a round at once on a new grant (door_round_wait)
            DOOR_EARLY["at"] = now()
        with LOCK:
            # this Mac app signs a door card of the long bounds (door_script_bounds); a read without the word is an
            # older Mac's, which signs only the short ones
            kv_set(DOOR_LONG_KEY, "1" if query.get("long") == "1" else None)
            view = door_view()
            # after the view: the round that read it holds each grant that it gives; held is the Mac's word of what
            # the door's file holds (owner API 1.234), and the answer gives this view's mark for it
            mark = door_round_read(view, query.get("held"))
        return self.json(200, dict(view, db=kv_get("db_id"), mark=mark), {"Cache-Control": "no-store"})

    def ui_door_save(self):
        """POST /ui/door (owner feature door_setup): the door's address and port, from the app's own Tailscale view
        of the device that has tag:door."""
        def read(data):
            import ipaddress
            address, port = data.get("address"), data.get("port", DOOR_PORT)
            try:
                ipaddress.ip_address(address)
            except (ValueError, TypeError):
                raise ValueError("address is the door's address on the private network") from None
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError("port is a port number")
            return {"address": address, "port": port}
        return self.ui_command("door", read, save_door_entry, kit=True)

    def ui_door_secrets(self):
        """POST /ui/door/secrets (owner feature door_setup): the hub's two door secrets, which the app made on the
        door with its root command door-hub-secrets, over its own SSH. They never show on a page."""
        def read(data):
            token, record = data.get("token"), data.get("record")
            if not all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_-]{32,128}", v) for v in (token, record)):
                raise ValueError("token and record are the two secrets that door-hub-secrets printed")
            DOOR_PENDING.clear()        # one link at a time; the record of the command names only the hashes
            DOOR_PENDING[data["request_id"]] = (token, record)
            return {"request_id": data["request_id"], "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                    "record_sha256": hashlib.sha256(record.encode()).hexdigest()}
        return self.ui_command("door/secrets", read, save_door_secrets, outside=door_mint_check)

    def ui_door_repo_app(self):
        """POST /ui/door/repo-app (owner feature door_setup; the order of `main` on GitHub, M2, row 6): GitHub's
        one-time code of a manifest flow for the App of one repository, which the door converts and keeps. The code
        passes the hub's memory only: the command's record names its SHA-256 (REPO_APP_PENDING, as DOOR_PENDING does for
        the door's secrets)."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "code", "repo"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            code, repo = data.get("code"), data.get("repo")
            if not isinstance(code, str) or not re.fullmatch(r"[A-Za-z0-9]{1,100}", code):
                raise ValueError("code is GitHub's one-time code of the manifest flow")
            if not isinstance(repo, str) or not GITHUB_FULL_NAME.fullmatch(repo.lower()):
                raise ValueError("Enter the GitHub project in the format owner/project.")
            for old in [k for k, (_, at) in REPO_APP_PENDING.items() if at < now() - 3600]:
                REPO_APP_PENDING.pop(old, None)     # GitHub's code is dead an hour after the press
            REPO_APP_PENDING[data["request_id"]] = (code, now())
            return {"request_id": data["request_id"], "repo": repo.lower(),
                    "code_sha256": hashlib.sha256(code.encode()).hexdigest()}
        return self.ui_command("door/repo-app", read, save_door_repo_app, outside=door_repo_app_send)

    def ui_door_repo_reach(self):
        """POST /ui/door/repo-reach (owner only; M5, order of `main` on GitHub): asks the door's POST
        /github/repo-reach whether one repository id is in any installation of the door's GitHub Apps (both the door's
        own App and every repository App in repo-apps.json). Never exposed to agents; returns only ids, counts and
        fixed words."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "repo_id", "known"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            repo_id, known = data.get("repo_id"), data.get("known")
            if not github_repo_id(repo_id):
                raise ValueError("repo_id is the repository's id of GitHub, a whole number")
            if not isinstance(known, dict) or not 1 <= len(known) <= DOOR_REACH_APPS_MOST:
                raise ValueError(f"known is an object of 1 to {DOOR_REACH_APPS_MOST} Apps, by their ids")
            for app_id, ids in known.items():
                if not isinstance(app_id, str) or not re.fullmatch(r"[1-9][0-9]{0,11}", app_id):
                    raise ValueError("each key of known is an App's id")
                if not isinstance(ids, list) or not 1 <= len(ids) <= DOOR_REACH_KNOWN_MOST or \
                        not all(github_repo_id(k) for k in ids) or len(set(ids)) != len(ids) or repo_id in ids:
                    raise ValueError(f"For each app, choose 1 to {DOOR_REACH_KNOWN_MOST} other projects. Select each "
                                     "project only once.")
            return {"repo_id": repo_id, "known": known}
        return self.ui_command("door/repo-reach", read, door_repo_reach_answer, outside=door_repo_reach_send)

    def ui_door_host(self):
        """POST /ui/door/host (owner feature door_setup, new-projects plan N8 (b)): the app's word about one business
        server: installed, passed or failed, with its words."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "host", "state", "said", "added"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            host, state, said = data.get("host"), data.get("state"), data.get("said", "")
            if not isinstance(host, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", host):
                raise ValueError("host is the server's name, as Tailscale gives it")
            if state not in DOOR_HOST_STATES:
                raise ValueError(f"state is one of {', '.join(DOOR_HOST_STATES)}")
            if not isinstance(said, str) or len(said) > 600 or "\n" in said:
                raise ValueError("said is one line of at most 600 characters")
            if not isinstance(data.get("added", False), bool):
                raise ValueError("added is true for a server that the owner added for apps in the app")
            return {"host": host, "state": state, "said": said, "added": data.get("added") is True}
        return self.ui_command("door/host", read, door_host_report)

    def ui_door_mode(self):
        """POST /ui/door/mode (owner feature door_mode_set): the owner's signed mode of one server, Auto or Full
        access, from the server's own row and with no Needs-you item (door_mode_set). Only the owner key of his Mac
        signs a mode, so a phone's call is refused here, as its Full access on the door's card is."""
        phone = self.request_device()

        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "host", "statement", "signature"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            if phone is not None:
                raise Refusal(409, "A server's mode needs the signature of the owner key on the Mac. Set it in "
                                   "Founderizer on the Mac.")
            host, statement, signature = data.get("host"), data.get("statement"), data.get("signature")
            if not isinstance(host, str) or not SERVER_HOST.fullmatch(host):
                raise ValueError("host is the server's name, as the door's access file gives it")
            if not isinstance(statement, str) or len(statement) > CENTRAL_STATEMENT_MAX or \
                    not isinstance(signature, str) or not CENTRAL_SIGNATURE.fullmatch(signature):
                raise ValueError("statement and signature are the owner's signed mode of the server: the statement "
                                 "as text, and the base64 of its DER signature")
            said = door_mode_form(statement)
            if said is None:
                raise ValueError("the statement is not a door-mode statement in its canonical form: {v: 1, kind: "
                                 "\"door-mode\", fleet, host, mode: auto or full, at}")
            if said["host"] != host:
                raise ValueError("the statement is not of this server")
            return {"host": host, "statement": statement, "signature": signature}
        return self.ui_command("door/mode", read, door_mode_set)

    def ui_door_store_key(self):
        """POST /ui/door/store-key (the door's stage B, piece H-S): one step of the owner's Save of a key for a
        cluster's store: open, none, made or updated, on the row of the request's Needs-you item (store_key_step).
        Only the owner key of his Mac signs the record, so a phone's call is refused here, as a server's mode is."""
        phone = self.request_device()

        def read(data):
            if phone is not None:
                raise store_refusal("mac_only", "A key for a cluster's store needs the signature of the owner key on "
                                                "the Mac. Save it in Founderizer on the Mac.")
            need, step = data.get("need"), data.get("step")
            if not isinstance(step, str) or step not in STORE_KEY_STEPS:
                raise ValueError("step is open, none, made or updated")
            fields = STORE_KEY_STEPS[step]
            extra = sorted(set(data) - {"request_id", "db", "need", "step"} - fields)
            if extra:
                raise ValueError(f"unknown field {extra[0]} for the step {step}")
            if type(need) is not int or not 0 < need < 2 ** 63:
                raise ValueError("need is the id of the request's Needs-you item, a whole number above 0")
            body = dict({"need": need, "step": step}, **{k: data.get(k) for k in fields})
            if "open_id" in fields and not (isinstance(body["open_id"], str)
                                            and STORE_UUID.fullmatch(body["open_id"])):
                raise ValueError("open_id is a UUID in lower case, new for each open")
            # a null is a field that was given: only an updated with neither key has no statement
            if "statement" not in fields or (step == "updated" and not {"statement", "signature"} & set(data)):
                return body
            if step == "made":
                if not isinstance(body["secret"], str) or not STORE_SECRET.fullmatch(body["secret"]):
                    raise ValueError("secret is the key's reference in the fleet's list of keys and logins")
                if not isinstance(body["remote"], str) or not STORE_UUID.fullmatch(body["remote"]):
                    raise ValueError("remote is the id of the store's item, a UUID in lower case")
            if store_key_form(body["statement"]) is None:
                raise ValueError("the statement is not a store-key statement in its canonical form: {v: 1, kind: "
                                 "\"store-key\", fleet, need, agent, repo, store_kind, store, namespace, name, "
                                 "remote, at}, one line")
            if not store_signature_form(body["signature"]):
                raise ValueError(f"signature is the padded base64 of the statement's DER signature, at most "
                                 f"{STORE_SIGNATURE_MAX} characters")
            return body
        return self.ui_command("door/store-key", read, store_key_step, still=store_open_gone)

    def ui_door_github_app(self):
        """POST /ui/door/github-app (owner feature door_setup): the ID of a GitHub App that the app made with GitHub's
        manifest flow, and the account it was made in. The door holds its key."""
        def read(data):
            owner, app_id = data.get("owner"), data.get("app_id")
            if not isinstance(owner, str) or not GITHUB_LOGIN.fullmatch(owner):
                raise ValueError("owner is the GitHub account that the App was made in")
            if not isinstance(app_id, str) or not re.fullmatch(r"[1-9][0-9]{0,11}", app_id):
                raise ValueError("app_id is the App's ID, as GitHub gave it")
            return {"owner": owner, "app_id": app_id}
        return self.ui_command("door/github-app", read, save_door_github_app, kit=True)

    def ui_vault_intake(self):
        """POST /ui/vault/intake (owner feature central_vault): one secret of the catalog, sealed in the owner's app to
        the central vault's own key, into the central vault (central_intake). The receipt is {login, saved}. The
        command record keeps the copy's checksum and never the copy, as POST /ui/secrets/deliver does.

        statement and signature (owner feature secret_replace): the owner's signed replace of the value under a
        reference that the central vault holds, as his app made them: {v, kind "replace", fleet, login, sha256 of this
        sealed copy, at}. Both or neither. The central vault checks them; the hub passes them on, and after the
        vault's "replaced" it sends the new value to each vault that holds a copy (value_replaced)."""
        copy = {}

        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "login", "ciphertext", "statement", "signature"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            text = sealed_copy(data.get("ciphertext"))
            if text is None:
                raise ValueError(f"ciphertext is an armored age file sealed to an X25519 key, of at most "
                                 f"{DEPOSIT_COPY_MAX} characters")
            if secret_hit(text):
                raise Refusal(422, "the copy holds a registered value in plain text")
            statement, signature = data.get("statement"), data.get("signature")
            if (statement is None) != (signature is None) or statement is not None and not (
                    isinstance(statement, str) and 0 < len(statement) <= CENTRAL_STATEMENT_MAX
                    and isinstance(signature, str) and CENTRAL_SIGNATURE.fullmatch(signature)
                    and replace_statement(statement)):
                raise ValueError("a replace needs statement, the owner's replace statement in its canonical form, and "
                                 "signature, the base64 of its signature")
            if statement is not None and not central_replaces():
                raise Refusal(409, "This version of Secrets can’t replace a saved value yet.")
            copy.update(text=text, statement=statement, signature=signature)
            return dict({"login": self.login_reference(data.get("login")),
                         "sha256": hashlib.sha256(text.encode()).hexdigest()},
                        **({"statement": statement} if statement is not None else {}))

        def act(body, answer):
            if "statement" in body:         # the owner replaced the value: each vault with a copy gets the new one
                value_replaced(body["login"], body["sha256"], answer)
            central_due()           # the next pass delivers it to the machines whose agents hold it
            log("owner", f"put {body['login']} into the central vault ({answer['saved']})")
            return {"login": body["login"], "saved": answer["saved"]}
        return self.ui_command("vault/intake", read, act, limit=DEPOSIT_COPY_MAX + 8192,
                               outside=lambda body: central_intake(body["login"], copy["text"], copy["statement"],
                                                                   copy["signature"]))

    def ui_vault_pin(self):
        """POST /ui/vault/pin (owner feature central_vault): the owner's signed statement that pins one machine's
        vault key, or unpins it, with its signature, as they came, to the central vault (central_statement)."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "statement", "signature"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            return self.signed_statement(data, ("pin", "unpin"))
        return self.ui_command("vault/pin", read, self.signed_receipt, outside=central_statement)

    def ui_vault_grant(self):
        """POST /ui/vault/grant (owner feature signed_grants): the owner's signed grant of a secret to an agent on its
        machine (grant, or model_grant for a model account's key: UI-API.md 1.430), or its end, or a secret into the
        grantable pool or out of it, with its signature, as they came, to the central vault (central_statement). The
        vault seals a copy only for what the owner signed this way."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "statement", "signature"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            if pool_statement_refusal(data):        # the AI providers build: an account's key goes into no pool
                raise pool_statement_refusal(data)
            return self.signed_statement(data, ("grant", "ungrant", "pool", "unpool", "default_pool", "model_grant"))
        return self.ui_command("vault/grant", read, self.signed_receipt, outside=central_statement)

    def ui_vault_launch(self):
        """POST /ui/vault/launch {"db", "statement", "signature"} (Founderizer Cloud, C-M6): the owner's signed launch
        statement (vault.py STATEMENTS "launch": up to 32 new servers that may pin their vault key once within its
        hour) and its signature, as they came, to the central vault's op launch (central_statement), outside LOCK. The
        same statement again is the vault's "same", so a retry needs no request id. The hub keeps which servers the
        statement names and until when (launch_kept), and asks launch_pin for each of them when it first reports its
        vault key (cloud_launch_pin_later), also while the owner's Mac is closed."""
        if not self.ui_allowed():
            return
        data = self.cloud_form(("db", "statement", "signature"))
        if data is None:
            return
        if data.get("db") != kv_get("db_id"):
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            body = self.signed_statement(data, ("launch",))
            answer = central_statement(body)
        except ValueError as e:
            return self.json(400, refusal_body(e))
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        central_due()
        with LOCK:
            launch_kept(answer)
            cloud_launch_pins_due(answer.get("machines") or [])     # C2b-S1: a server that reported its key before
        log("owner", f"the central vault took a launch statement for {len(answer.get('machines') or [])} servers "
                     f"({answer.get('saved')})")
        return self.json(200, {k: answer[k] for k in ("kind", "launch", "machines", "expires", "saved") if k in answer},
                         {"Cache-Control": "no-store"})

    def ui_vault_recovery(self):
        """POST /ui/vault/recovery (owner feature central_vault): the owner's signed statement of the recovery key that
        the central vault seals its backup to, with its signature, as they came (central_statement)."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "statement", "signature"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            return self.signed_statement(data, ("recovery",))
        return self.ui_command("vault/recovery", read, self.signed_receipt, outside=central_statement)

    def ui_vault_client(self):
        """POST /ui/vault/client (owner API 1.317, F17 piece P1; no app uses it yet): a statement about the list of the
        owner's devices, client-add or client-end, which the list key of one of them signed, with its signature, as they
        came, to the central vault (central_statement). The vault checks it against its own list. 409 while the vault's
        program takes no list (its status says lists: true when it does)."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "statement", "signature"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            said = self.signed_statement(data, ("client-add", "client-end"))
            if not central_ok():                # a vault that does not answer is a 503, as each statement of central_call
                raise Refusal(503, "Founderizer can’t connect to Secrets.")
            if not central_takes_lists():
                raise Refusal(409, "This version of Secrets can’t accept a device list yet.")
            return said
        return self.ui_command("vault/client", read, client_statement_taken, outside=central_statement)

    @staticmethod
    def signed_statement(data, kinds):
        """The body of POST /ui/vault/pin, /recovery, /grant and /client: a statement of one of these kinds and its
        signature, as they came. The hub reads the statement's kind and nothing else of either."""
        statement, signature = data.get("statement"), data.get("signature")
        if not (isinstance(statement, str) and 0 < len(statement) <= CENTRAL_STATEMENT_MAX) or \
                statement_kind(statement) not in kinds:
            raise ValueError(f"statement is the owner's signed statement of kind {' or '.join(kinds)}, as text of at "
                             f"most {CENTRAL_STATEMENT_MAX} characters")
        if not (isinstance(signature, str) and CENTRAL_SIGNATURE.fullmatch(signature)):
            raise ValueError("signature is the base64 of the statement's DER signature")
        return {"statement": statement, "signature": signature}

    @staticmethod
    def signed_receipt(body, answer):
        """The receipt of a statement the central vault took: its kind, its machine, key, secret and agent where it
        has them, and what the vault did (saved: new, same, replaced or removed). The next pass reads the pins and
        the signed grants again."""
        central_due()
        log("owner", f"the central vault took a {answer['kind']} statement"
                     + (f" of {answer['login']}" if isinstance(answer.get("login"), str) else "")
                     + (f" to {answer['agent']}" if isinstance(answer.get("agent"), str) else "")
                     + (f" for {answer['machine']}" if isinstance(answer.get("machine"), str) else "")
                     + f" ({answer.get('saved')})")
        return {k: answer[k] for k in ("kind", "machine", "recipient", "login", "agent", "saved") if k in answer}

    def ui_capacity(self, query):
        """Who can take work now: suitability, availability per runtime account, shared accounts."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        expertise, needs, login = (query.get(k) or None for k in ("expertise", "needs", "login"))
        if expertise is not None and not TAG.fullmatch(expertise) or needs not in (None, "none", "browser", "screen") \
                or login is not None and not BWS_REF.fullmatch(login):
            return self.json(400, {"error": "expertise is a tag, needs is none, browser or screen, login is bws://<uuid>"})
        kit_reads_ahead(profile_paths())       # git outside LOCK: capacity_view reads each profile
        with state_moment():            # a moment of the records: under LOCK this read held every writer (DR-1)
            view = capacity_view(None, expertise, needs, login)
        filters = {"expertise": expertise, "needs": needs, "login": login}
        return self.json(200, scrub(dict(view, db=generation, filters=filters)), {"Cache-Control": "no-store"})

    def ui_profiles(self, query):
        """Every agent's profile at the hub revision, in sections (owner API 1.3).

        Release A (SPEC-V34 3.A4.2), each optional: agent=<name> reads that agent's profile alone (404 for no such
        agent); include_text=0 leaves out each profile's `text` (its sections stay whole); clean_hidden=1 adds to each
        profile `masked`, with sha256 null when scrub() masked any of it, so that no write takes a masked profile as
        its base, and `_mcp_meta` with the hidden characters counted, never removed (a profile backs a write). Any of
        them adds `applied`. Never cut or packed. Without them the answer is that of before, byte for byte."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        release_a = owner_read_new(query, PROFILES_READ)
        try:
            clean, with_text = owner_read_flag(query, "clean_hidden"), owner_read_flag(query, "include_text", True)
            one = query.get("agent")
            if one is not None and not AGENT_NAME.match(one):
                raise Refusal(400, "Enter an agent’s name.")
            if one is not None and one not in agents():
                raise Refusal(404, code="no_such_agent")
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        names = [one] if one is not None else None
        kit_reads_ahead([f"profiles/{one}.md"] if names else profile_paths())       # git outside LOCK
        unread, profiles = None, []
        with LOCK:
            rev = kit_revision(fresh=True)
            for name in (names or agents()) if rev else ():
                try:                # a profile that git gives no answer for is never one with sha256 null, which
                    profiles.append(profile_view(name, rev, strict=True))      # is the base of no profile yet
                except KitUnread:
                    unread = name
                    break
        if not rev:
            return self.json(503, refusal_words.answer("revision_unreadable"))
        if unread is not None:
            return self.json(503, refusal_words.answer("profile_unread", agent=shown_role(unread)))
        if not release_a:
            return self.json(200, scrub(dict(db=generation, revision=rev, profiles=profiles)),
                             {"Cache-Control": "no-store"})
        shown, out = OwnerShown(clean, "a profile"), []
        for view in profiles:
            safe = scrub(view)
            masked = safe != view
            if clean:
                safe.update(sha256=None if masked else safe["sha256"], masked=masked)
                shown.masked = shown.masked or masked
            if not with_text:
                del safe["text"]
            shown.count(safe["sections"])
            shown.count(safe.get("text"))
            out.append(safe)
        answer = dict(db=generation, revision=rev, profiles=out, applied=owner_read_applied(query, PROFILES_READ))
        if clean:
            answer["_mcp_meta"] = shown.meta()
        return self.json(200, answer, {"Cache-Control": "no-store"})

    def ui_github_repos(self, query):
        """GET /ui/github/repos (owner feature repo_picker): every repository that the fleet's GitHub Apps reach, by
        account, for the app's list that gives an agent its repositories. problem says what could not be read."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        found, problem = github_repo_list()
        return self.json(200, {"db": generation, "problem": problem,
                               "accounts": [{"account": e["name"], "repos": e["repos"], "whole": e.get("whole") is True}
                                            for e in found.values() if not e.get("product")]},
                         {"Cache-Control": "no-store"})

    def ui_resources(self, query):
        """GET /ui/resources (owner feature resource_grants): what a duty can need, as the owner already holds it. Each
        resource with the secrets it uses, the owner's standing for it (grantable up to a level, or kept) and the
        agents that hold it now. No value and no token: a secret is its reference and its name. The Release B form
        (SPEC-V34 B3.1, resources_read_form) filters before any resource is built and pages the resources and the
        accounts, each list alone; clean_hidden=1 alone keeps the answer of before and adds step 2 and `_mcp_meta`."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            form = resources_read_form(query)
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        kit_reads_ahead(["team.json"])         # git outside LOCK
        rev = kit_revision(fresh=True)          # before the moment, as GET /ui/team
        # a moment of the records: under LOCK this read held every writer for 20 seconds on the owner's hub, and the Mac
        # app's vault read ran out of time behind it (18 December 2026, T-12016)
        with state_moment():
            try:
                team, sha, _ = team_view(rev)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
            if form is not None and form["paged"]:
                result, count = resources_read(team, form, generation, rev, sha)
            else:
                result = dict(resources_view(team), db=generation, revision=rev, sha256=sha)
                result["github"] = {"unreached": github_unreached(r["what"] for r in result["resources"]
                                                                  if r["kind"] == "repo")}
        result = owner_b_scrub(result, form)
        if form is not None:
            result = resources_page(result, count, form) if form["paged"] else owner_clean_only(result, form)
        return self.json(200, result, {"Cache-Control": "no-store"})

    def ui_resource(self):
        """POST /ui/resources (owner feature resource_grants): the standing of one resource. policy {"max", "to"} lets
        the manager hand it out up to that level, to any worker or lead ("workers"); null keeps it for the owner alone
        ({"owner": true}); "default" takes the entry out, so the default counts (owner feature pool_default, owner API
        1.328). It changes no grant of its own: only who may give this resource."""
        def read(data):
            base = self.integration_base(data, ("resource", "policy"))
            rid, policy = data.get("resource"), data.get("policy")
            if not isinstance(rid, str) or not resource_parts(rid.strip().lower())[0]:
                raise ValueError(f"resource must be <kind>:<what>, with a kind of "
                                 f"{', '.join(sorted(RESOURCE_LEVELS))}")
            if policy is not None and policy != "default" and not isinstance(policy, dict):
                raise ValueError('policy must be {"max", "to"}; null, which keeps it for the owner; or "default", '
                                 'which takes the entry out')
            return {"base_sha256": base, "resource": rid.strip().lower(), "policy": policy}
        return self.ui_command("resources", read, save_resource, kit=True)

    def ui_resource_take(self):
        """POST /ui/resources/take (owner feature resource_grants): one agent's hold of one resource ends, whoever gave
        it. Since the grant is the authorization, this one step is the owner's control after a grant, so it needs no
        base: two clicks on two holders never undo each other."""
        def read(data):
            self.only(data, ("resource", "agent"))
            rid, agent = data.get("resource"), data.get("agent")
            if not isinstance(rid, str) or not resource_parts(rid.strip().lower())[0]:
                raise ValueError(f"resource must be <kind>:<what>, with a kind of "
                                 f"{', '.join(sorted(RESOURCE_LEVELS))}")
            if not isinstance(agent, str) or not AGENT_NAME.match(agent):
                raise ValueError("Enter an agent’s name.")
            return {"resource": rid.strip().lower(), "agent": agent}
        return self.ui_command("resources/take", read, take_resource, kit=True)

    def ui_notes(self, agent, query):
        """One agent's own working notes and every version of them. The agent writes these, not the owner: the
        profile stays the owner's words and this stays the agent's."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            if agent not in agents():
                return self.json(404, refusal_words.answer("no_such_agent"))
            try:
                result = dict(notes_view(agent, **memory_paging(query, NOTES_PAGE_MOST, "before_revision")),
                              db=generation)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_notes_restore(self, agent):
        """POST /ui/notes/<agent>/restore (owner feature memory_undo, owner API 1.277): the owner takes one agent's
        notes back to the words of an earlier version, as a new version (notes_restore). The owner writes no new
        words: the notes are the agent's own."""
        def read(data):
            self.only(data, ("revision",))
            revision = data.get("revision")
            if isinstance(revision, bool) or not isinstance(revision, int) or not 1 <= revision < 2 ** 53:
                raise ValueError("Enter the notes version number. Use a whole number starting at 1.")
            return {"agent": agent, "revision": revision}
        return self.ui_command(f"notes/{agent}/restore", read,
                               lambda body: notes_restore(agent, body["revision"], now()))

    def ui_skills(self, query):
        """GET /ui/skills (design v4 D7): every agent's own skills at the hub's revision, or one agent's (agent=<name>),
        each with its newest commit. The agents write them; no screen shows them, and the admin MCP reads them."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        agent = query.get("agent") or None
        if agent is not None and agent not in agents():
            return self.json(404, refusal_words.answer("no_such_agent"))
        result = {"db": generation, "agent": agent, "skills": skills_view(agent)}
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_profile_orders(self, query):
        """GET /ui/profile-orders (owner API 1.318, F15 piece 2): the orders that put a profile in order with no card,
        of one agent (agent=<name>) or of every agent, newest first: each line that left a section or came back into
        it, and the place of a line that left. A read changes nothing; no screen shows it, and the admin MCP reads it
        (fleet_read page profile_orders). A line comes back with save_profile, or with a plan of the manager's that
        gives its section with that line again."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        agent = query.get("agent") or None
        if agent is not None and agent not in agents():
            return self.json(404, refusal_words.answer("no_such_agent"))
        result = {"db": generation, "agent": agent, "orders": profile_orders_view(agent)}   # it reads git, so no LOCK
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_skill_remove(self):
        """POST /ui/skills/remove (design v4 D7): the owner removes one agent's skill, its whole folder, in one commit
        of his own. It needs no base: what it removes is named, and a skill that is gone already is a 404."""
        def read(data):
            self.only(data, ("agent", "name"))
            agent, name = data.get("agent"), data.get("name")
            if not isinstance(agent, str) or not AGENT_NAME.match(agent):
                raise ValueError("Enter an agent’s name.")
            if not isinstance(name, str) or not re.fullmatch(SKILL_NAME, name):
                raise ValueError("name must be a skill's name: a-z, 0-9 and -, with a letter or a digit first")
            return {"agent": agent, "name": name}
        return self.ui_command("skills/remove", read, lambda body: skill_remove(body["agent"], body["name"]),
                               unlocked=True)

    def ui_memory(self, agent, query):
        """GET /ui/memory/<agent> (owner feature agent_memory): one agent's lessons that stand, each with the hub's
        own evidence. The agent writes these, not the owner: the owner's one write is a removal, with why
        (ui_memory_forget). A read changes nothing."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            if agent not in agents():
                return self.json(404, refusal_words.answer("no_such_agent"))
            try:
                result = dict(memory_view(agent, **memory_paging(query, MEMORY_MOST, "before_id", "q")), db=generation)
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_memory_forget(self, agent, memory_id):
        """POST /ui/memory/<agent>/<id>/forget (owner feature memory_undo, owner API 1.277): the owner removes one
        lesson of one agent, with why (memory_forget). The history keeps it, as it keeps the agent's own removal."""
        def read(data):
            self.only(data, ("why",))
            return {"agent": agent, "memory": memory_id,
                    "why": goal_text(data.get("why"), "why", MEMORY_REASON, one_line=True)}
        return self.ui_command(f"memory/{agent}/{memory_id}/forget", read,
                               lambda body: memory_forget(agent, memory_id, body["why"], now()))

    def ui_history(self, query):
        """GET /ui/history (owner feature history, AUTONOMY.md P6): one agent's history, or every agent's, searched by
        words, dates, person, task and kind, the best first; with ref, that record in full. The owner reads every
        record, his own chats included. A read changes nothing he sees: the index it brings up to date is quiet. The
        Release B form (SPEC-V34 B4.2, history_read_form): exclude_kind, the packed page and its cursor, ref pages
        and refs, and the slices of a record."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            form = history_read_form(query)
            if form is not None:
                return self.json(200, history_read(query, form, generation), {"Cache-Control": "no-store"})
            result = history_view(query)
        except ToolError as e:
            return self.json(400, refusal_body(e))
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        return self.json(200, scrub(dict(result, db=generation)), {"Cache-Control": "no-store"})

    def ui_costs(self, query):
        """GET /ui/costs (owner feature costs, AUTONOMY.md P8): what the work of every agent cost from `from` to `to`
        (the last HISTORY_WINDOW days by default), each number with the period of the same length before it; agent=
        narrows it to one agent and minimum= is the results a kind of work needs in each period to be compared. With
        by= (owner feature costs_by, owner API 1.260) the answer is the tokens of that period by day, agent, model, kind
        or machine alone (costs_series)."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        try:
            end = history_when(query["to"], "to", end=True) if query.get("to") else now()
            start = history_when(query["from"], "from") if query.get("from") else end - HISTORY_WINDOW * 86400
            if not 0 < end - start <= HISTORY_WINDOW_MAX * 86400:
                raise ToolError(f"from comes before to, at most {HISTORY_WINDOW_MAX} days before it.")
            who = query.get("agent")
            if who and who not in agents():
                raise ToolError(f"There is no agent {who} in the team.")
            minimum = int(query.get("minimum") or COSTS_MINIMUM)
            if not 1 <= minimum <= 1000:
                raise ToolError("minimum is a whole number from 1 to 1000.")
            by = costs_by(query.get("by"))
        except ValueError:
            return self.json(400, {"error": "minimum is a whole number from 1 to 1000."})
        except ToolError as e:
            return self.json(400, refusal_body(e))
        names = [who] if who else list(agents())
        # a moment of the records: a year of slots, or two periods of every check's runs, holds no writer back. Under
        # LOCK costs_view held every writer for 10 to 18 seconds on the owner's hub (16 December 2026, T-11669).
        with state_moment():
            result = costs_series(names, start, end, by, everyone=not who) if by else \
                costs_view(names, start, end, minimum)
        return self.json(200, scrub(dict(result, db=generation)), {"Cache-Control": "no-store"})

    def ui_responsibilities(self, query):
        """Every duty with its watches, its counters, its open cases and its marker (owner API 1.13)."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        if duty_page_requested(query, plural=True):
            return self.ui_duty_page(generation, query)
        with LOCK:
            t0 = now()
            result = {"db": generation,
                      "limits": {"duties_per_agent": DUTY_MAX, "watches_per_duty": DUTY_WATCH_MAX,
                                 "repeat_days": DUTY_REPEAT_DAYS},
                      "responsibilities": [duty_view(r, t0) for r in q("SELECT * FROM responsibilities ORDER BY id")]}
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_responsibility(self, duty_id, query):
        """One duty with its cases, newest first, and its history."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        if len(str(duty_id)) > 19 or not 1 <= int(duty_id) <= DUTY_ID_MAX:
            return self.json(400, {"error": "invalid responsibility id"})
        duty_id = int(duty_id)
        if duty_page_requested(query, plural=False):
            return self.ui_duty_page(generation, query, duty_id)
        try:
            before, limit = int(query.get("before") or 0), int(query.get("limit") or 50)
            if not 0 <= before < 2 ** 53 or not 1 <= limit <= 200:
                raise ValueError()
        except ValueError:
            return self.json(400, {"error": "before must be a case id and limit 1 to 200"})
        with LOCK:
            r = duty_row(duty_id)
            if not r:
                return self.json(404, {"error": "no such responsibility"})
            rows = q("SELECT * FROM duty_cases WHERE responsibility=? AND (?=0 OR id<?) ORDER BY id DESC LIMIT ?",
                     (duty_id, before, before, limit + 1))
            cases = [duty_case_view(c) for c in rows[:limit]]
            history = [dict(x) for x in q("SELECT id, ts, by, kind, detail FROM duty_history WHERE responsibility=? "
                                          "ORDER BY id DESC LIMIT 50", (duty_id,))]
            result = {"db": generation, "responsibility": duty_view(r), "cases": cases,
                      "next": rows[limit]["id"] + 1 if len(rows) > limit else None, "history": history}
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_duty_page(self, generation, query, duty_id=None):
        """Only for the optional owner read parameters. Keep the native response and its defaults above."""
        try:
            page = DutyPage(generation, query, duty_id)
            with state_moment() as (_, t0), logins_held(secret_key()):
                result = page.read(t0)
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        return self.json(200, result, {"Cache-Control": "no-store"})

    def ui_standing(self, query):
        """GET /ui/standing: the standing items, newest first (AUTONOMY.md P3); with agent, the ones that it keeps, also
        a team item that is for others alone, and the team items of the agents above it that are for it
        (standing_named). `steers` of an item names the agents that it steers."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        agent = query.get("agent") or None
        try:
            before, limit = int(query.get("before") or 0), int(query.get("limit") or STANDING_PAGE)
            if not 0 <= before < 2 ** 53 or not 1 <= limit <= STANDING_PAGE:
                raise ValueError()
        except ValueError:
            return self.json(400, {"error": f"before must be an item id and limit 1 to {STANDING_PAGE}"})
        with LOCK:
            holders = [agent] + line_above(agent) if agent else None
            if agent and agent not in agents() and not q1("SELECT 1 FROM standing WHERE agent=?", (agent,)):
                return self.json(404, refusal_words.answer("no_such_agent"))
            # with agent, whole pages until enough of them are for it: only standing_named reads the names of an item
            rows, at, size = [], before, (STANDING_PAGE if agent else limit) + 1
            while len(rows) <= limit:
                page = q("SELECT * FROM standing WHERE (?=0 OR id<?)"
                         + (f" AND (agent=? OR (scope='team' AND agent IN ({','.join('?' * len(holders))})))"
                            if agent else "") + " ORDER BY id DESC LIMIT ?",
                         (at, at, *((agent, *holders) if agent else ()), size))
                rows += [r for r in page if not agent or r["agent"] == agent or standing_named(r, agent)]
                if len(page) < size:
                    break
                at = page[-1]["id"]
            result = {"db": generation, "standing": [standing_view(r) for r in rows[:limit]],
                      "next": rows[limit]["id"] + 1 if len(rows) > limit else None}
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_kpis(self, query):
        """GET /ui/kpis?agent=<name>[&weeks=<1-26>] (owner API 1.275, lanes/agent-kpis.md, spec 8.1): the agent's
        active KPIs with their weekly values, the marks of their changes and the newest value, for the KPIs tab."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        agent = query.get("agent") or None         # none: every agent's, as each owner page answers with no word
        try:
            weeks = int(query.get("weeks") or 8)
            if not 1 <= weeks <= KPI_WEEKS_MAX:
                raise ValueError()
        except ValueError:
            return self.json(400, {"error": f"weeks must be 1 to {KPI_WEEKS_MAX}"})
        with LOCK:
            if agent is not None and agent not in agents():
                return self.json(404, refusal_words.answer("no_such_agent"))
            t0 = now()
            rows = q("SELECT * FROM standing WHERE kind='kpi' AND ended IS NULL AND (? IS NULL OR agent=?) ORDER BY "
                     "agent, id", (agent, agent))
            result = {"db": generation, "agent": agent, "kpis": [kpi_view(r, t0, weeks) for r in rows]}
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_standing_end(self, item):
        """POST /ui/standing/<id>/end: the owner ends one standing item of any agent. The agent's running sessions are
        told at once, and an item that a person gave gets its line in his chat with the fleet manager
        (standing_said)."""
        def read(data):
            self.only(data, ("why",))
            why = data.get("why", "")
            if not isinstance(why, str) or len(why) > STANDING_WHY_MAX:
                raise ValueError(f"why must be text of at most {STANDING_WHY_MAX} characters")
            return {"item": item, "why": " ".join(why.split())}

        def act(body):
            r = q1("SELECT * FROM standing WHERE id=?", (item,))
            if not r:
                raise Refusal(404, "no such standing item")
            if r["ended"]:
                raise Refusal(409, f"{iref(item)} has already ended")
            with transaction():
                standing_end_rows(r, "owner", "owner", body["why"] or None, now())
            return {"standing": standing_view(q1("SELECT * FROM standing WHERE id=?", (item,)))}
        return self.ui_command(f"standing/{item}/end", read, act)

    def ui_duty_state(self, duty_id):
        def read(data):
            action, note = data.get("action"), data.get("note", "")
            if action not in DUTY_ACTIONS:
                raise ValueError("action must be pause, resume, retire or reopen")
            if not isinstance(note, str) or len(note) > 2000:
                raise ValueError("Keep the note to 2,000 characters or fewer.")
            return {"responsibility": duty_id, "action": action, "note": note.strip(),
                    "base_revision": base_revision(data)}

        def act(body):
            r = duty_row(duty_id)
            if not r:
                raise Refusal(404, "no such responsibility")
            if body["base_revision"] != r["revision"]:
                raise Conflict("the responsibility changed meanwhile; reload it", revision=r["revision"])
            refused = w1_state_refusal(r, body["action"], "owner")      # W1 2.3: a duty with a person: no reopen
            if refused:
                raise Refusal(409, refused)
            extra = duty_state_change(r, body["action"], "owner", body["note"])
            return dict(extra, responsibility=duty_view(duty_row(duty_id)))
        return self.ui_command(f"responsibilities/{duty_id}/state", read, act, receipt=DUTY_RECEIPT)

    def ui_profile_save(self, agent):
        def read(data):
            base = data.get("base_sha256")
            if base is not None and not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be a lowercase SHA-256 hex digest or null")
            sections = profile_sections(data.get("sections"))
            if profile_too_large(agent, sections):
                raise ValueError("the profile is larger than 32 KiB")
            # SPEC-V34 3.A1.3: a tool's write of a profile that scrub() masks is refused before its claim, so that no
            # receipt is kept; save_profile checks it again in the turn of the write
            session = (self.headers.get("X-Fleet-Session") or "").strip() or None
            if request_hand(self.headers.get("X-Fleet-Client", "").strip(), self.ui_device, None, None,
                            session) == "tool":
                profile_guard(agent)
            return {"agent": agent, "base_sha256": base, "sections": sections}

        def act(body):
            if agent not in agents():
                raise Refusal(404, code="no_such_agent")
            unknown = profile_unknown_file(body["sections"])
            if unknown:
                raise Refusal(400, f"{unknown} is not in the knowledge catalog")
            page = reviewer_page_refusal(agent, body["sections"])
            if page:
                raise Refusal(400, page)
            return save_profile(agent, body["base_sha256"], body["sections"])
        return self.ui_command(f"profiles/{agent}", read, act, unlocked=True)

    def ui_knowledge_list(self, query):
        """GET /ui/knowledge/list. An unread catalog must not return a cached list or a false empty page."""
        if not self.ui_allowed():
            return
        try:
            limit = owner_list_limit(query, {"prefix", "query", "after_path"}, 100, 200)
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        scopes = ("owner", "internal") if self.ui_device is None else ("owner",)
        try:
            catalog = knowledge_entries()
            if isinstance(catalog, UnreadCatalog):
                return self.json(503, refusal_words.answer("knowledge_unread"))
            with LOCK:
                updated = dict(DB.execute("SELECT path, updated_at FROM owner_knowledge"))
        except sqlite3.Error:
            return self.json(503, refusal_words.answer("knowledge_unread"))
        prefix, term = query.get("prefix", ""), query.get("query", "").casefold()
        totals, rows = {"owner": 0, "internal": 0}, []
        with logins_held(secret_key()):
            for entry in catalog:
                scope = entry["scope"]
                if scope not in scopes:
                    continue
                stamp = updated.get(entry["path"]) if scope == "owner" else None
                row = dict(knowledge_public(entry), updated_at=stamp)
                item, shown = owner_list_item(row, query, "a knowledge file")
                path = item["path"]
                if not path.startswith(prefix) or (term not in path.casefold() and term not in item["title"].casefold()):
                    continue
                totals[scope] += 1
                if "after_path" not in query or path > query["after_path"]:
                    rows.append((scope, item, shown))
        rows.sort(key=lambda r: (r[1]["path"], r[0]))
        page = owner_list_page(query, limit, rows, "next_after_path", "path", owner=[], internal=[],
                               total_owner=totals["owner"], total_internal=totals["internal"])
        return self.json(200, page, {"Cache-Control": "no-store"})

    def ui_knowledge(self, query):
        """One knowledge file with its text (owner feature owner_knowledge): /ui/state lists the files without their
        text. An internal file for the owner's computer only (knowledge_internal_read, phone_knowledge), by the
        lookup that ui_allowed made: a device that the owner adds or removes meanwhile reads none."""
        if not self.ui_allowed():
            return
        return self.json(*phone_knowledge(query, internal=self.ui_device is None))

    def ui_knowledge_change(self):
        """The owner's knowledge files (owner feature owner_knowledge): add a file's text {title, text, source}, add a
        page {url}, keep a file that the owner attached {attachment, title?} (attachment_knowledge), give a file new text
        in place {path, text}, or delete one file {path, delete: true}. Each but a delete is refused (knowledge_key) when
        it holds what looks like a key that the owner did not keep: key_kept, the SHA-256 of each part that their "Keep
        it" kept (owner API 1.335). Each change is a row and a blob of the hub's store (R15), and no commit.
        The hub reads a page, and an attachment's own bytes, before it takes the lock; the body that a repeat
        compares keeps the text's digest only."""
        made = {}
        # key_kept counts only from the owner's own Mac app on the owner's computer ("app" with the Mac app's label):
        # an AI session or a program says nothing for the owner (request_hand), no device may write here (device_may
        # gives devices GET /ui/knowledge only), and the PC app reads knowledge only
        session = (self.headers.get("X-Fleet-Session") or "").strip() or None
        client = self.headers.get("X-Fleet-Client", "").strip()
        hand = request_hand(client, self.request_device(), None, None, session)
        mac_app = hand == "app" and client.startswith("founderizer-swift/")

        def owner_path(path):
            if not (isinstance(path, str) and re.fullmatch(r"knowledge/owner/[A-Za-z0-9._/-]+\.md", path)
                    and ".." not in path.split("/")):
                raise ValueError("path must be a Markdown file in knowledge/owner/")
            return path

        def read(data):
            fields = set(data) - {"request_id", "db", "key_kept"}
            # The gate for older apps (the Door area's read): a Mac app of 1.335 and later always sends key_kept, []
            # when nothing was kept, so a Mac app request with no field is an older app, which keeps the behaviour of
            # before until it updates (its knowledge box asks the owner, Founderizer 0.1.476). Every other request is
            # checked: no other app of the owner's has ever written knowledge (device_may gives devices GET only, and
            # the PC app reads only), so none is an older writer, and a later one is checked from its first version
            # (the coordinator's validator, S2 of 28 November 2026)
            checked = not mac_app or "key_kept" in data
            kept = data.get("key_kept", [])
            if not (isinstance(kept, list) and len(kept) <= KEY_KEPT_MOST and
                    all(isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x) for x in kept)):
                raise ValueError("key_kept is the SHA-256 of each part that the owner kept, as lower-case hex, or absent")
            if kept and not mac_app:
                raise ValueError("key_kept is the owner's own Keep it in the owner's app, which no other caller sends; "
                                 "an AI session asks the owner to save the text from the app")
            kept = set(kept)

            def check(texts, before=""):
                if checked:
                    knowledge_key_check(texts, kept, before)
            if "delete" in data:
                if fields != {"path", "delete"} or data["delete"] is not True:
                    raise ValueError("a delete sends only path and delete: true")
                return {"path": owner_path(data.get("path")), "delete": True}
            if "path" in data:
                if fields != {"path", "text"} or not isinstance(data["text"], str):
                    raise ValueError("a change sends only path and the file's new text")
                made["text"] = data["text"]
                rev = kit_revision(fresh=True)
                before = git_blob(rev, owner_path(data["path"])) if rev else None
                check([knowledge_saved_text(data["text"])], (before or b"").decode("utf-8", "replace"))
                # the search for logins of knowledge_content, before LOCK (the coordinator's validator, R3-S1: a file
                # with an embedded picture held LOCK 33 s with 155 logins); the check under LOCK reads the cache
                try:
                    content = knowledge_replaced(owner_path(data["path"]), before, data["text"], search=False) \
                        if before is not None else None
                except Refusal:         # the same refusal comes under LOCK, in its turn
                    content = None
                if content is not None:
                    logins_search_ahead(content.decode())
                return {"path": owner_path(data["path"]), "replace": True,
                        "sha256": hashlib.sha256(data["text"].encode()).hexdigest()}
            if "url" in data:
                if fields != {"url"}:
                    raise ValueError(f"unknown field {sorted(fields - {'url'})[0]}")
                url = knowledge_url(data["url"])
                check([url])        # its Source line; the page itself is a stranger's text
                title, text = page_markdown(*fetch_page(url))
                made["content"] = knowledge_content(title or url, url, "fetched", text)
                return {"url": url, "path": OWNER_KNOWLEDGE + knowledge_slug(url.split("://", 1)[1]) + ".md"}
            if "attachment" in data:
                extra = sorted(fields - {"attachment", "title"})
                if extra:
                    raise ValueError(f"unknown field {extra[0]}")
                try:
                    aid = int(str(data["attachment"]).strip().upper().removeprefix("A-"))
                    if aid < 1:
                        raise ValueError()
                except (ValueError, TypeError, AttributeError):
                    raise ValueError("attachment names one file the owner attached, for example A-3") from None
                if data.get("title") is not None and not isinstance(data["title"], str):
                    raise ValueError("title must be one line of 1 to 120 characters, or absent")
                row = q1("SELECT * FROM attachments WHERE id=?", (aid,))
                if not row:
                    raise Refusal(404, f"You didn't attach the file A-{aid}.")
                if row["kept"]:
                    raise Refusal(409, f"A-{aid} is already saved as {row['knowledge']}.")
                path, made["content"], title = attachment_knowledge(row, data.get("title"))
                check([made["content"].decode("utf-8", "replace")])
                return {"attachment": aid, "path": path, "title": title,
                        "sha256": hashlib.sha256(made["content"]).hexdigest()}
            extra = sorted(fields - {"title", "text", "source"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            title = knowledge_line(data.get("title"), "title", 120)
            source = knowledge_line(data.get("source"), "source", 200)
            if not isinstance(data.get("text"), str):
                raise ValueError("text must be the file's text")
            check([title, source, knowledge_saved_text(data["text"])])       # as the hub saves them
            made["content"] = knowledge_content(title, source, "added", data["text"])
            return {"path": OWNER_KNOWLEDGE + knowledge_slug(title) + ".md", "title": title, "source": source,
                    "sha256": hashlib.sha256(data["text"].encode()).hexdigest()}

        def act(body):
            if body.get("delete"):
                return knowledge_delete(body["path"])
            if body.get("replace"):
                return knowledge_replace(body["path"], made["text"])
            if body.get("attachment"):
                # read() ran before the lock, as the {url} shape's fetch does, so the row is checked again here:
                # between the two the sweep may have taken it, or another command may have kept it.
                row = q1("SELECT * FROM attachments WHERE id=?", (body["attachment"],))
                if not row:
                    raise Refusal(404, f"You didn't attach the file A-{body['attachment']}.")
                if row["kept"]:
                    raise Refusal(409, f"A-{body['attachment']} is already saved as {row['knowledge']}.")
            added = knowledge_add(body["path"], made["content"], body.get("attachment"))
            if body.get("attachment"):
                # The row that stays is the keeping: ATTACH_GOING lets no kept row go, and the file half of the sweep
                # leaves every file a remaining row names. So this one UPDATE is what takes the file out of the
                # ninety days, and it follows the commit: a file marked kept whose knowledge file was never
                # committed would be a file the hub keeps for ever for nothing.
                with transaction():
                    DB.execute("UPDATE attachments SET kept=?, knowledge=? WHERE id=?",
                               (now(), body["path"], body["attachment"]))
                added = dict(added, attachment=body["attachment"])
            return added
        # A kept attachment is checked before the commit and marked after it, and the sweep of old attachments must
        # not take it between the two: that one keeps LOCK (ui_command, unlocked).
        return self.ui_command("knowledge", read, act, limit=4 * MIB, unlocked=lambda body: "attachment" not in body)

    def ui_knowledge_access(self):
        """POST /ui/knowledge/access (owner feature knowledge_hierarchy): update hierarchical sharing anchors and/or
        customer-session visibility (`customer_visible`, V5-M1) of one owner knowledge file."""
        def read(data):
            fields = set(data) - {"request_id", "db"}
            unknown = sorted(fields - {"path", "anchors", "visibility", "customer_visible"})
            if unknown:
                raise ValueError(f"unknown field {unknown[0]}")
            path = data.get("path")
            if not (isinstance(path, str) and re.fullmatch(r"knowledge/owner/[A-Za-z0-9._/-]+\.md", path)
                    and ".." not in path.split("/")):
                raise ValueError("path must be a Markdown file in knowledge/owner/")
            if not (fields & {"anchors", "visibility", "customer_visible"}):
                raise ValueError("provide anchors, visibility, or customer_visible")
            out = {"path": path}
            if "visibility" in data:
                vis = data["visibility"]
                if vis not in ("company", "subtree", "agent"):
                    raise ValueError("visibility must be company, subtree, or agent")
                if vis == "company":
                    if "anchors" in data:
                        raise ValueError("do not send anchors with visibility: company")
                    out["anchors"] = [manager_name()]
                elif vis == "agent":
                    if "anchors" in data:
                        raise ValueError("do not send anchors with visibility: agent")
                    out["anchors"] = []
                else:
                    if "anchors" not in data or not isinstance(data["anchors"], list) or not data["anchors"]:
                        raise ValueError("visibility: subtree requires a non-empty anchors list")
            if "anchors" in data:
                raw = data["anchors"]
                if not isinstance(raw, list) or len(raw) > 32 or not all(isinstance(a, str) for a in raw):
                    raise ValueError("anchors must be a list of up to 32 agent names")
                cleaned = sorted(set(raw))
                for a in cleaned:
                    if a not in agents() or role_of(a) not in ("manager", "lead"):
                        raise ValueError(f"anchor {a!r} must be an active manager or lead")
                if data.get("visibility") == "subtree" and manager_name() in cleaned:
                    raise ValueError("visibility: subtree cannot include the fleet manager; use visibility: company")
                out["anchors"] = cleaned
            if "customer_visible" in data:
                if not isinstance(data["customer_visible"], bool):
                    raise ValueError("customer_visible must be true or false")
                out["customer_visible"] = data["customer_visible"]
            return out

        def act(body):
            path = body["path"]
            rev = kit_revision(fresh=True)
            with transaction():
                row = DB.execute("SELECT customer_visible FROM owner_knowledge WHERE path=?", (path,)).fetchone()
                if row is None:
                    raise Refusal(404, f"{path} is not in the owner's knowledge")
                cust_vis = bool(row["customer_visible"])
                if "anchors" in body:
                    DB.execute("DELETE FROM owner_knowledge_shares WHERE path=?", (path,))
                    for anchor in body["anchors"]:
                        DB.execute("INSERT OR IGNORE INTO owner_knowledge_shares(path, anchor) VALUES(?,?)",
                                   (path, anchor))
                if "customer_visible" in body:
                    cust_vis = body["customer_visible"]
                    DB.execute("UPDATE owner_knowledge SET customer_visible=? WHERE path=?",
                               (1 if cust_vis else 0, path))
                anchors = [r["anchor"] for r in DB.execute(
                    "SELECT anchor FROM owner_knowledge_shares WHERE path=? ORDER BY anchor", (path,)).fetchall()]
            meta = knowledge_visibility_meta(anchors, cust_vis)
            log("owner", f"knowledge access {path}: visibility={meta['visibility']} anchors={meta['anchors']} customer_visible={meta['customer_visible']}")
            return dict(path=path, **meta, read_by=knowledge_readers(path, rev))

        return self.ui_command("knowledge/access", read, act)

    def ui_team_chat_app(self):
        """POST /ui/team/chat-apps: one account in team.json, with the rules of POST /ui/team/repos."""
        def read(data):
            base, aid, account = self.integration_base(data, ("id", "account")), data.get("id"), data.get("account")
            if not isinstance(aid, str) or not CHAT_ACCOUNT.fullmatch(aid):
                raise ValueError("id must be 1 to 40 characters a-z 0-9 - that start with a letter or a digit")
            if "account" not in data or not (account is None or isinstance(account, dict)):
                raise ValueError("account must be {app, label, agents, unknown, enabled}, or null to remove it")
            if account is not None and isinstance(account.get("label"), str):
                account = dict(account, label=account["label"].strip())
            return {"base_sha256": base, "id": aid, "account": account}
        return self.ui_command("team/chat-apps", read, save_chat_app, kit=True)

    def ui_agent_key(self, agent):
        """The owner registers, replaces or removes an agent's key (owner API 1.12), also for an agent that team.json
        does not list yet. Each change revokes every session credential of the agent at once. The key of an agent on
        a server whose own service registers its agents' keys (INSTALL_KEY) is replaced, never removed: without a key
        the address of that machine would name the agent again, and its helper cannot register one there
        (helper_key)."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "sha256", "delete"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            if "delete" in data:
                if data["delete"] is not True or "sha256" in data:
                    raise ValueError("delete must be true, without sha256")
                machine = (agents().get(agent) or {}).get("machine")
                if machine and INSTALL_KEY in server_features(machine):
                    raise ValueError(f"the server service of {machine} registers {agent}'s key, so it is replaced and "
                                     f"never removed: run fleet.py key {agent} --rotate there as {agent}'s own user, "
                                     f"and register the SHA-256 that it prints")
                return {"agent": agent, "delete": True}
            if not isinstance(data.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", data["sha256"]):
                raise ValueError("give sha256 (64 lowercase hex characters) or delete: true")
            return {"agent": agent, "sha256": data["sha256"]}

        def act(body):
            t0, deleting = now(), body.get("delete") is True
            with transaction():
                if deleting:
                    DB.execute("DELETE FROM agent_keys WHERE agent=?", (agent,))
                else:
                    DB.execute("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,'owner') ON CONFLICT(agent) "
                               "DO UPDATE SET sha256=excluded.sha256, created=excluded.created, source='owner'",
                               (agent, body["sha256"], t0))
                revoke_sessions(agent, t0)
            # the hand that did it, so that the doctor and the owner see a tool's change of a key (Door's ruling of 28
            # November 2026: the tool's replace and removal stay open, and the stop of an agent is a written limit)
            log("owner", f"{'removed' if deleting else 'registered'} the agent key of {agent} "
                         f"(hand {CALL.hand or 'none'})")
            return {"agent": agent, "key": not deleting, "since": None if deleting else t0}
        return self.ui_command(f"team/agents/{agent}/key", read, act)

    def ui_agent_rename(self, agent):
        """POST /ui/team/agents/<agent>/rename (owner feature agent_rename): the agent's new name, everywhere."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "base_sha256", "name", "spelling"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            base, name = data.get("base_sha256"), data.get("name")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            if not (isinstance(name, str) and AGENT_NAME.fullmatch(name)) or name in RESERVED_AGENT_NAMES:
                raise ValueError("Use 2 to 31 characters. Start with a lowercase letter and use only a–z, 0–9 and "
                                 "hyphens. Avoid “owner” and other names reserved by Founderizer.")
            return {"agent": agent, "base_sha256": base, "name": name, "spelling": spelling_read(data, name)}
        return self.ui_command(f"team/agents/{agent}/rename", read, lambda body: rename_agent(agent, body), kit=True)

    def owner_press(self):
        """True for the owner's own press in the app on a computer that runs commands, as a Run card's press (Fable's
        check of 20 November 2026): the hand `app` (request_hand), from no enrolled device, and an owner's computer
        with `run`. Never an AI session (also one with the app's label), the owner's tools, a program, a phone, a
        connected app or a PC, whose word would change the owner's rule of 2 November 2026 (no agent on the hub's
        server) for them. The confirmation of a move onto the hub's own server (share_hub) and the step one of the
        fleet's servers (set_shape, the Door area's M3 of 23 November 2026) take it: the word that they write is
        lasting, and the Mac runs root's step for it. The label is the client's own claim: this stops an honest AI
        session, not a program that lies."""
        client = self.headers.get("X-Fleet-Client", "").strip()
        session = (self.headers.get("X-Fleet-Session") or "").strip() or None
        device = self.request_device()
        return request_hand(client, device, None, None, session) == "app" and not device and \
            "run" in owner_computer()["can"]

    def ui_agent_move(self, agent):
        """POST /ui/team/agents/<agent>/move (owner feature agent_move): the agent on an empty server. runtime (owner
        feature manager_server): the AI provider of an agent that gets its first server, which the owner chose.
        share_hub (owner feature agent_move_share_hub): the owner's confirmation that the own server of a hub that
        takes no agents takes them, for this move onto it (move_agent), from the owner's app alone. Held with F1 P8
        (HUB_MOVE_HELD): until its piece the field is unknown here, 400, as before P8."""
        pressed = self.owner_press()

        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "base_sha256", "server", "runtime", "share_hub"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            if "share_hub" in data and HUB_MOVE_HELD:      # F1 P8 held: no field of this version, as before P8
                raise ValueError("unknown field share_hub")
            base, server, runtime = data.get("base_sha256"), data.get("server"), data.get("runtime")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            if not (isinstance(server, str) and SERVER_NAME.fullmatch(server)):
                raise ValueError("server must be the name of a server")
            if runtime is not None and runtime not in SWITCH_RUNTIMES:
                raise ValueError("Choose ChatGPT or Claude.")
            if "share_hub" in data and data["share_hub"] is not True:
                raise ValueError("share_hub must be true, or absent")
            return {"agent": agent, "base_sha256": base, "server": server, "runtime": runtime,
                    **({"share_hub": True, "pressed": pressed} if "share_hub" in data else {})}
        return self.ui_command(f"team/agents/{agent}/move", read, lambda body: move_agent(agent, body), kit=True)

    def ui_agent_move_targets(self, agent, query):
        """GET /ui/team/agents/<agent>/move (owner feature agent_move_targets): each server, and whether the agent can
        move there now or after a wait (move_targets). A read changes nothing."""
        if not self.ui_allowed():
            return
        generation = kv_get("db_id")
        if query.get("db") != generation:
            return self.json(409, refusal_words.answer("hub_changed"))
        with LOCK:
            if agent not in agents():
                return self.json(404, refusal_words.answer("no_such_agent"))
            result = dict(move_targets(agent), db=generation, time=now())
        return self.json(200, scrub(result), {"Cache-Control": "no-store"})

    def ui_agent_remove(self, agent):
        """POST /ui/team/agents/<agent>/remove (owner feature agent_remove): the agent leaves the fleet, with all that
        is its own, on the hub and on its server (remove_agent)."""
        def read(data):
            extra = sorted(set(data) - {"request_id", "db", "base_sha256"})
            if extra:
                raise ValueError(f"unknown field {extra[0]}")
            base = data.get("base_sha256")
            if not (isinstance(base, str) and re.fullmatch(r"[0-9a-f]{64}", base)):
                raise ValueError("base_sha256 must be the SHA-256 of team.json")
            return {"agent": agent, "base_sha256": base}
        return self.ui_command(f"team/agents/{agent}/remove", read, lambda body: remove_agent(agent, body), kit=True)
