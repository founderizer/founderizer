# hub/helper_routes.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the helpers',
# hooks', bridge's and servers' routes of Handler (HelperRoutes, a base of Handler).

import base64, contextlib, diagnostics, functools, hashlib, hmac, json, lifecycle, math, mcp, re, secrets, shutil
import subprocess, threading, time, unicodedata, uuid


# helper_claude_env: the windows of a Claude start, the form of a variable's name, and the most names of one report
# (fleet.CLAUDE_ENV_NAME and fleet.CLAUDE_ENV_REPORT_MOST, which test_shell_box holds to these)
CLAUDE_ENV_WINDOW = re.compile(r"T-[1-9][0-9]{0,17}|C-[1-9][0-9]{0,11}|manager|owner-chat|conversation")
CLAUDE_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,199}")
CLAUDE_ENV_NAMES = 64


class HelperRoutes:
    """The routes of the helpers, hooks, the bridge, the servers and the code: methods of Handler,
    which takes them as its third base. Each one runs as a method of Handler (self is its request)."""


    def helper_generation_ok(self):
        """Apply generation_ok to /helper/* routes after authentication succeeds (AUD-08)."""
        parts = self.route()[0]
        if parts[:1] != ["helper"]:
            return True
        body_data = None
        if self.command == "POST" and getattr(self, "_raw", None) is not None and \
                parts[:2] not in (["helper", "events"], ["helper", "session"], ["helper", "desktop"]):
            ctype = (self.headers.get("Content-Type") or "").lower()
            if "json" in ctype:
                body_data = self.form()
        return self.generation_ok(data=body_data, bridge=False)

    def server_caller(self, name):
        """A call of a server service: from a server's own machine (calls_from), with that server's key. The server's
        name, or None after a 403. The caller is the server at its address, whatever name the path gives, which proves
        as much as the name did: a machine renamed after its name in Tailscale (rename_machine) calls with its old name
        until its checkout has the new one. On the Cloud servers' own socket the path names that server too: no server
        there takes another name."""
        src, token = self.client_address[0], self.bearer()
        with LOCK:                      # never between a rename's records and its team.json (rename_machine)
            server = next((m for m in server_names() if self.calls_from(m) and server_key_matches(m, token)), None)
        if server is None or self.servers_socket and server != name:
            log("hub", f"REFUSED a server call for {name} from {src}")      # never the key
            self.json(403, {"error": f"{src} is not the server {name}, or this is not its server key"})
            return None
        return server

    def join_script(self):
        """GET /join: the join script, with this hub's address in it, and the fleet's id, release channel and track,
        from which a Mac takes its signed vault (the id is no secret: every Mac's vault updater keeps it in a file
        anyone reads). The track is early for a fleet whose setting releases.early is on, as the hub's own releases
        are (PRODUCT.md 4.3, "Two tracks"). It holds no code and no secret. kv_get and not fleet_id(): this GET writes
        nothing."""
        ip, port = hub_address()
        data = git_blob(kit_revision(), "join.sh")
        if data is None:
            return self.send(404, "This hub has no join script.\n", "text/plain; charset=utf-8")
        text = data.decode().replace("__FLEET_HUB__", f"http://{ip}:{port}").replace(
            "__FLEET_REPO__", join_repo(ip, port)).replace(
            "__FLEET_ID__", kv_get("fleet_id") or "").replace("__FLEET_CHANNEL__", release_channel().rstrip("/"))
        text = text.replace("__FLEET_TRACK__", "early" if setting("releases.early") else "approved")
        return self.send(200, text, "text/plain; charset=utf-8", {"Cache-Control": "no-store"})

    def code(self, parts, query):
        """GET /code/<repo>/info/refs?service=git-upload-pack and POST /code/<repo>/git-upload-pack (owner feature
        code_over_hub_port, CODE_SERVICE): the one repository that the git service serves, read only. A push is 403,
        and any other repository or path 404. Who may read the configuration ref: code_allowed."""
        plain = "text/plain; charset=utf-8"
        # git sends neither: a page's script that a browser on a machine of the fleet runs does (a review of 16
        # November 2026), and it never could speak git://
        if self.headers.get("Sec-Fetch-Site") is not None or self.headers.get("Origin") is not None:
            return self.send(403, "A browser does not fetch the fleet's code.\n", plain)
        if len(parts) < 3 or parts[1] != served_repository():
            return self.send(404, "This hub serves no such repository.\n", plain)
        rest, service = parts[2:], query.get("service")
        if rest == ["git-receive-pack"] or (rest == ["info", "refs"] and service == "git-receive-pack"):
            return self.send(403, "This repository is read only.\n", plain)
        if self.command == "GET" and rest == ["info", "refs"] and service == CODE_SERVICE:
            run = (f"/{parts[1]}/info/refs", f"service={CODE_SERVICE}", None)
        elif self.command == "POST" and rest == [CODE_SERVICE]:
            run = (f"/{parts[1]}/{CODE_SERVICE}", "", self.body())
        else:
            return self.send(404, "This path serves git's smart protocol, to fetch, and nothing else.\n", plain)
        return self.code_run(*run) if self.code_allowed(run[2] is None) else None

    def code_allowed(self, advert):
        """Whether this fetch reads the repository (the design of 28 November 2026; CODE_CALLER), else False after a
        refusal. A fetch with a key that matches its X-Fleet-Caller reads both refs, and its GET info/refs (`advert`,
        one for each fetch) is kept by its reader. A fetch with neither header reads both refs until step (c) holds;
        then only a machine of team.json from its own address that reads its status with its own key now and whose
        helper is older than the release that keys its fetches (code_stranded), in the log by count, and every other
        one is refused. Anything else is refused (code_caller)."""
        caller, t0 = self.code_caller(), now()
        self.code_space = None              # git's namespace for this fetch (vault_step), or the repository's own refs
        if caller is False:
            return False
        if caller:
            if advert and caller[0] != "join":
                config_read_kept(caller, t0)
            if caller[0] == "vault":        # one that lacks the hub's release keys finds the release that brings them
                self.code_space = vault_step(caller[1])
            return True
        if self.servers_socket:         # each Cloud server has a key: none of the ways below without one is for it
            return self.code_refused("key_required")
        if not config_keyed_only() and not CODE_KEYED["unsure"]:     # no answer of git yet after a start: closed
            return True
        if cloud_mode():                # C-S6: each machine of a cloud fleet joined with a key, so none is stranded
            return self.code_refused("key_required")
        machine = code_stranded(self.client_address[0], t0)
        if machine is None:
            return self.code_refused("key_required")
        if advert:
            counted_line(CODE_STRANDED, machine, lambda count: (
                f"{machine} fetched the configuration with no key from its own address {count} "
                f"{'time' if count == 1 else 'times'} since this hub started: its helper is older than the release "
                f"that keys its fetches. Its next release comes from here; if it fetches over git:// only, run its "
                f"join line again, or repair it from the app"))
        return True

    def code_caller(self):
        """Who this fetch says it is, with its key: None with neither Authorization nor X-Fleet-Caller (a fetch with no
        key), (kind, name, key_made) when the key is that reader's (code_key_caller; a join code's is ("join", "",
        None)), and False after a refusal. Only a value that is no join code counts, as POST /join counts them
        (code_tries), and only up to its limit: past it the hub reads no code from that address, a right one neither."""
        token, said, src, t0 = self.bearer(), self.headers.get(CODE_CALLER), self.client_address[0], now()
        reader = self.headers.get(CODE_READER)
        if token is None and said is None and reader is None:
            return None
        if said is None:
            return self.code_refused("caller_missing")
        said = said.strip()
        if not token:                   # no Authorization, or one that is not a bearer token
            return self.code_refused("key_missing")
        agent = CODE_AGENT.fullmatch(said)
        if not agent and said not in CODE_KINDS:
            return self.code_refused("caller_unknown")
        if self.servers_socket and (agent.group(1) in CLOUD_NO_AGENTS if agent else said != "server"):
            return self.code_refused("servers_only")        # before a join code or the owner's key is read
        if reader is not None and (reader.strip() != "vault" or said != "server"):
            return self.code_refused("reader_unknown")
        if said == "join":
            if src in (address_of("owner"), hub_address()[0]):
                return self.code_refused("join_here")
            if code_tries(src, t0) >= JOIN_TRIES:
                return self.code_refused("tries")
            read = code_join(src, token, t0)
            if read == "read":
                return ("join", "", None)
            if read == "none":          # only a value that is no code counts, as in join_server
                with area("quiet"):
                    ins("INSERT INTO join_failures(address,ts) VALUES(?,?)", (src, t0))
            return self.code_refused("join")
        caller = code_key_caller(self.calls_from, token, said, reader and reader.strip())
        if caller:
            return caller
        return self.code_refused("agent", agent.group(1)) if agent else self.code_refused(said)

    def code_refused(self, why, name=None):
        """A fetch refused for its key or its headers, or for want of a key after step (c): 403, or 429 past the
        count of wrong join codes, with the words of CODE_WORDS as text, which git prints as "remote: ..." lines. The
        log gets a row for the first such refusal of an address, then for each tenth up to the hundredth, then for
        each hundredth, with the count (as refuse_counted): never a key, and never the name that the request gave.
        False."""
        src = self.client_address[0]
        counted_line(CODE_REFUSALS, (why, src), lambda count: (
            f"REFUSED {count} {'fetch' if count == 1 else 'fetches'} of the configuration from {src} since this hub "
            f"started: {why}"))
        self.send(429 if why == "tries" else 403, CODE_WORDS[why].format(name=name) + "\n",
                  "text/plain; charset=utf-8", {"Retry-After": str(JOIN_WINDOW)} if why == "tries" else None)
        return False

    def code_run(self, path_info, query, body):
        """`git http-backend` for one request (CGI), and its answer streamed: git's head as this answer's status and
        headers, then what git writes, in chunks as git writes it, never whole in the hub's memory (a hub of 1 GB).
        Outside LOCK, in a process group of git's own. A client that takes nothing for CODE_IDLE seconds, a client that
        goes, and a git that writes nothing for as long end that group."""
        plain = "text/plain; charset=utf-8"
        if self.request_version != "HTTP/1.1":
            return self.send(505, "Git fetches over HTTP/1.1 here.\n", plain)
        ctype = None
        if body is not None:
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            encoding = (self.headers.get("Content-Encoding") or "").strip().lower()
            if ctype != CODE_TYPE or encoding not in ("", "identity", "gzip", "x-gzip"):
                return self.send(415, f"A fetch's request is {CODE_TYPE}, plain or gzip.\n", plain)
            if encoding in ("gzip", "x-gzip"):
                body = code_unpack(body)
                if body is None:
                    return self.send(413, "A fetch's request is at most 1 MiB, also unpacked, and one whole gzip "
                                          "stream.\n", plain)
        protocol = (self.headers.get("Git-Protocol") or "").strip()
        program = shutil.which(CODE_BACKEND[0], path=CODE_PATH)
        if program is None:
            return self.send(503, "This hub has no git.\n", plain)
        if not CODE_RUNS.acquire(blocking=False):
            return self.send(503, "The hub serves as many fetches as it can now. Run the line again in a minute.\n",
                             plain, {"Retry-After": "60"})
        proc, ended, kept = None, False, self.connection.gettimeout()
        try:
            env = code_environment(self.command, path_info, query, None if body is None else len(body), ctype,
                                   protocol if CODE_PROTOCOL.fullmatch(protocol) else None)
            if self.code_space:
                env["GIT_NAMESPACE"] = self.code_space
            proc = subprocess.Popen([program, *CODE_BACKEND[1:]], env=env, cwd=env["GIT_PROJECT_ROOT"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    start_new_session=True)
            threading.Thread(target=code_feed, args=(proc.stdin, body), daemon=True).start()
            out, raw, split = proc.stdout.fileno(), b"", None
            try:
                while split is None:
                    data = code_read(out)
                    if not data or len(raw) + len(data) > 65536:
                        return self.send(502, "git gave no answer that the hub can pass on.\n", plain)
                    raw += data
                    split = code_split(raw)
            except TimeoutError:
                return self.send(504, "git gave no answer in time.\n", plain)
            status, headers = code_head(split[0])
            self.answered = True
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                self.connection.settimeout(CODE_IDLE)
                data = split[1] or code_read(out)
                while data:
                    self.connection.sendall(b"%x\r\n%s\r\n" % (len(data), data))
                    data = code_read(out)
                if proc.wait(timeout=CODE_IDLE) != 0:
                    self.close_connection = True    # no last chunk: git's client reads a cut answer, never a whole one
                    return
                self.connection.sendall(b"0\r\n\r\n")
                ended = True
            except (OSError, subprocess.TimeoutExpired):
                self.close_connection = True        # the client went or took nothing, or git stopped: the group ends
        finally:
            if proc is not None:
                code_end(proc, ended)
            with contextlib.suppress(OSError):
                self.connection.settimeout(kept)
            CODE_RUNS.release()

    def body_sent(self):
        """Whether a request of a method that reads no body (GET, HEAD, DELETE) came with one: the hub reads none, so
        its bytes would stay on the kept connection and be read as the next request (the plan install-auto-repair,
        part 2; the connected apps' socket and the gate answer such a request 400 as well)."""
        lengths = [value.strip() for value in self.headers.get_all("Content-Length") or []]
        return bool(self.headers.get_all("Transfer-Encoding")) or any(value != "0" for value in lengths)

    def join(self):
        """POST /join: a new server joins with a join code. The code goes in the body, never in a URL, and the hub logs
        only the server's name and address."""
        if len(self.body()) > 4096:
            return self.json(413, {"error": "the request is too large"})
        try:
            body = join_input(self.form())
        except ValueError as e:
            return self.json(400, refusal_body(e))
        src = self.client_address[0]
        if cloud_mode():                # C-M3: the name is the cloud code's (join_server), and no Tailscale is read
            body["name"] = None
            try:
                with kit_lock():
                    return self.json(200, join_server(src, body))
            except Refusal as e:
                return self.json(e.status, refusal_body(e))
        # Its name in Tailscale is its name in Fleet: the last read of the machine names first, and a new read only for
        # a good code that the last read's name did not join, outside LOCK, because the command may take 5 seconds
        body["name"] = MACHINE_NAMES["names"].get(src)
        for fresh in (False, True):
            try:
                with kit_lock():        # its team.json commit waits for a write in its turn (KIT), never meets it
                    result = join_server(src, body)
                return self.json(200, result)
            except Refusal as e:
                if e.status not in (409, 503) or fresh:     # a 409 of the last read's name may be older than Tailscale
                    return self.json(e.status, refusal_body(e))
            status = tailnet_status()
            body["name"] = tailnet_machines(status).get(src)
            if status is not None and not body["name"]:
                return self.json(409, {"error": "This server isn't connected to Founderizer's private network."})

    def server_status(self, name):
        """POST /server/<name>/status: the reading of a server service, as a helper's machine reading without an agent."""
        name = self.server_caller(name)
        if name is None:
            return
        if len(self.body()) > 16384:
            return self.json(413, {"error": "status report is too large"})
        try:
            data = validate_status(self.form())
        except (ValueError, TypeError) as e:
            return self.json(400, {"error": f"invalid status: {e}"})
        reading = {k: data[k] for k in ("revision", "os", "security", "runtimes", "access", "features", "load")}
        # one OS user for each agent: whom each agent here runs as; on Linux the agents' browser parts and the room
        # for them (plan 04); its last start check of a release (lifecycle.keep_start_check); what it says of root's
        # upkeep (lifecycle.upkeep); the revision that it moves to now, while it is in the middle of an update
        # (server.Service.update); and the hub's revision that it knew as it read
        reading.update({k: data[k] for k in ("agents", "browser", "room", "start_check", "upkeep", "updating", "heard")
                        if data.get(k) is not None})
        if secret_hit(json.dumps(reading)):
            return self.json(422, {"error": "registered login refused"})
        old = q1("SELECT data FROM server_status WHERE server=?", (name,))
        with area("state" if not old or said(json.loads(old["data"])) != said(reading) else "activity"):
            q("INSERT INTO server_status(server,data,reported) VALUES(?,?,?) ON CONFLICT(server) DO UPDATE SET "
              "data=excluded.data, reported=excluded.reported", (name, json.dumps(reading), now()))
        browser_room_seen(name, reading, now())         # build plan 04 (D6): a real shortage takes a place
        head, desired = config_head(), kit_revision()       # P1: the hub's own tip now, beside the 30 s reading
        named = machine_commit(head or desired, "server", name) if head or desired else None
        if named != (head or desired):
            desired = named         # it slept through a change of the release keys: both fields say what it takes first
        return self.json(200, {"ok": True, "desired_revision": desired, "server": name,
                               **({CONFIG_HEAD: named} if head else {})})

    def server_egress(self, name):
        """POST /server/<name>/egress (owner feature hosts): the outgoing gate's counts, which the server's own service
        took from the gate with its reading, each row named by an agent of that server, and the gate's state. The
        answer is the gate's policy, which the service gives the gate: "records" for every gate in this step."""
        name = self.server_caller(name)
        if name is None:
            return
        if len(self.body()) > 4 * 1024 * 1024:
            return self.json(413, {"error": "the gate's counts are too large: post at most 2,000 rows at a time"})
        data = self.form()
        rows, gate = data.get("rows"), data.get("gate")
        other = data.get("other_users", 0)
        if data.get("installed") is False:      # the server has no gate (`--egress off`): its gate's state goes
            with LOCK, area("activity"), transaction():
                DB.execute("DELETE FROM egress_servers WHERE server=?", (name,))
            return self.json(200, {"ok": True, "kept": 0, "policy": EGRESS_POLICY})
        if not isinstance(rows, list) or len(rows) > EGRESS_ROWS_MOST or \
                (gate is not None and not isinstance(gate, dict)) or isinstance(other, bool) or \
                not isinstance(other, int) or not 0 <= other < 2 ** 31:
            return self.json(400, {"error": f"rows is a list of at most {EGRESS_ROWS_MOST} rows, and gate an object"})
        if gate is not None and len(json.dumps(gate)) > 4096:
            return self.json(400, {"error": "gate is the gate's short state"})
        # root's word on the table, which the service posts when the gate does not answer (False: a service from
        # before that word), and the number of this part of the report
        table, part = data.get("table", False), data.get("part", 0)
        if (table is not False and table is not None and (isinstance(table, bool) or not isinstance(table, int))) or \
                isinstance(part, bool) or not isinstance(part, int) or part < 0:
            return self.json(400, {"error": "table is root's version of the table or null, and part a number"})
        with LOCK:
            here = {a for a, entry in agents().items() if entry.get("machine") == name}
            kept = [r for r in (egress_row(r, here) for r in rows) if r is not None]
            with area("activity"), transaction():
                egress_keep(name, gate, kept, other + len(rows) - len(kept), table, part == 0)
        return self.json(200, {"ok": True, "kept": len(kept), "policy": EGRESS_POLICY})

    def server_homes(self, name):
        """POST /server/<name>/homes (owner feature homes): each agent user's home reading, which the server's own
        service made as that user (home_reading.py). An agent that is not of this server is not kept."""
        name = self.server_caller(name)
        if name is None:
            return
        if len(self.body()) > 8 * 1024 * 1024:
            return self.json(413, {"error": "the home readings are too large"})
        readings = self.form().get("agents")
        if not isinstance(readings, dict) or len(readings) > 64:
            return self.json(400, {"error": "agents is an object of at most 64 agents, each with its reading"})
        kept = []
        for agent, raw in readings.items():
            if not isinstance(agent, str) or not AGENT_NAME.match(agent):
                continue
            try:                # one agent's reading costs no other agent's
                reading, items = home_reading_checked(raw)      # before the lock: secret_hit reads the logins
                with LOCK:      # the agent is checked in the same hold as its write: a delete meanwhile keeps nothing
                    if (agents().get(agent) or {}).get("machine") != name:
                        continue
                    with area("activity"), transaction():
                        home_keep(name, agent, reading, items)
            except Exception:       # noqa: BLE001
                print_fault()
                continue
            kept.append(agent)
        return self.json(200, {"ok": True, "kept": sorted(kept)})

    def server_setup(self, name):
        """POST /server/<name>/setup: the installer's last press on a new Mac. `boot` is this boot of the Mac, and
        `restarts` is false on a Mac with FileVault on, which no automatic login brings back after a restart."""
        name = self.server_caller(name)
        if name is None:
            return
        if len(self.body()) > 4096:
            return self.json(413, {"error": "the request is too large"})
        data = self.form()
        with LOCK:
            return self.json(*mac_setup_finish(name, data.get("boot"), data.get("restarts")))

    def mac_setup_page(self, token):
        """GET /mac-setup/<token>: the page of a new Mac's last proof. Only a real browser runs its script."""
        with LOCK:
            row = q1("SELECT 1 FROM mac_setups WHERE token=? AND state='proving'", (token,))
        if not row:
            return self.send(404, "No such page.\n", "text/plain; charset=utf-8")
        return self.send(200, MAC_SETUP_PAGE, "text/html; charset=utf-8")

    def mac_setup_seen(self, token):
        """POST /mac-setup/<token>: that page's script ran in a real browser (mac_setup_prove)."""
        with LOCK:
            row = q1("SELECT server FROM mac_setups WHERE token=? AND state='proving'", (token,))
            # From that Mac's own address: another Chrome on the same account proves nothing about this Mac.
            if not row or self.client_address[0] != address_of_machine(row["server"]):
                return self.json(404, {"error": "no such page"})
            q("UPDATE mac_setups SET seen=COALESCE(seen,?), updated=? WHERE server=?", (now(), now(), row["server"]))
        return self.json(200, {"ok": True})

    def server_needs(self, name):
        """GET /server/<name>/needs: what the agents of this Mac need, for its installer (server_needs)."""
        name = self.server_caller(name)
        if name is None:
            return
        return self.json(200, server_needs(name))

    def server_jobs(self, name):
        """GET /server/<name>/jobs: the open jobs of this server, oldest first, with the hub's own configuration tip
        (config_head) so a server service follows a commit that just added a job without waiting for its next status
        report. A rename job also names the agent's old name (was), and a job for an agent that keeps the OS user of
        an earlier name names that user."""
        name = self.server_caller(name)
        if name is None:
            return
        rows = q("SELECT id,kind,agent,runtime,state,was,user FROM server_jobs WHERE server=? AND state IN "
                 "('queued','running','needs_owner') ORDER BY id", (name,))
        jobs = []
        for r in rows:
            job = {k: r[k] for k in ("id", "kind", "agent", "runtime", "state")}
            # A remove job names the user itself: the agent is no longer in team.json (agent_remove)
            user = r["user"] if r["kind"] == "remove" else (agents().get(r["agent"]) or {}).get("user")
            here = q1("SELECT 1 FROM mac_setups WHERE server=? AND agent=? AND state='waiting'", (name, r["agent"]))
            # the AI providers build: an agent on a key or a model server signs in nowhere. The job's field decides,
            # not the table: a Grok agent with a key installs with no sign-in also when Grok has one (step 4). Its
            # lines name the provider that the owner picked, never the program (the wave 1 review, R2): the server's
            # service takes `provider_label` (server.provider_label).
            none = lifecycle.model_account(team_read(), agents().get(r["agent"]))
            jobs.append(dict(job, **({"was": r["was"]} if r["was"] else {}), **({"user": user} if user else {}),
                             **({"sign_in": "none"} if none else {"sign_in": "at_the_mac"} if here else {}),
                             **({"provider_label": account_label(none)} if none and account_label(none) else {})))
        head = config_head()        # fresh hub config tip, beside the status route's own (additive for older helpers)
        return self.json(200, {"jobs": jobs, **({CONFIG_HEAD: machine_commit(head, "server", name)} if head else {})})

    def server_signin(self, name):
        """POST /server/<name>/signin: this server asks the hub to sign one of its agents in (owner feature
        agent_signin), at the sign-in step of an install or a prepare job. It starts the one sign-in there is,
        machine_signin, so the owner reads the link and pastes the code in the app exactly as on the Machines page."""
        name = self.server_caller(name)
        if name is None:
            return
        if len(self.body()) > 4096:
            return self.json(413, {"error": "the request is too large"})
        data = self.form()
        try:
            with LOCK:
                started = start_server_login(name, data.get("agent"), data.get("runtime"))
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        return self.json(200, started)

    def server_job(self, name, job):
        """POST /server/<name>/jobs/<id>: the state of one job of this server."""
        name = self.server_caller(name)
        if name is None:
            return
        try:
            update = job_input(self.form())
        except ValueError as e:
            return self.json(400, refusal_body(e))
        if secret_hit(json.dumps(update)):
            return self.json(422, {"error": "registered login refused"})
        with LOCK:
            row = q1("SELECT * FROM server_jobs WHERE id=? AND server=?", (job, name))
            if not row:
                return self.json(404, {"error": "no such job"})
            if row["state"] not in JOB_OPEN:
                return self.json(409, {"error": f"the job is {row['state']}"})
            prompt = update["prompt"] or {}
            if prompt.get("kind") == "signin":
                login = q1("SELECT state, detail, timed_out FROM signin_jobs WHERE id=? AND agent=?",
                           (prompt["login"], row["agent"])) if prompt["agent"] == row["agent"] else None
                if not login:
                    return self.json(409, {"error": "that sign-in is not this job's agent's"})
                # **A sign-in that failed before its job named it.** The machine can end it within seconds now (a
                # window that stopped, a code the provider refused), before this service posted the prompt that
                # names it, and sign_in_job_failed then found no job to end: the job waited at needs_owner for the
                # quarter of an hour. It ends here with the sign-in's own words, and the service's wait ends at once.
                if login["state"] == "failed":
                    fail_sign_in_job(row, prompt["login"], login["detail"], bool(login["timed_out"]),
                                     step=update["step"])
                    return self.json(409, {"error": f"sign-in L-{prompt['login']} already failed"})
            if update["key_sha256"]:
                try:
                    install_key(row, update["key_sha256"])
                except Refusal as e:
                    return self.json(e.status, refusal_body(e))
            q("UPDATE server_jobs SET state=?, step=?, detail=?, prompt=?, timed_out=?, updated=? WHERE id=?",
              (update["state"], update["step"], update["detail"],
               json.dumps(update["prompt"]) if update["prompt"] else None, 1 if update["timed_out"] else None,
               now(), job))
            # Under the same lock as the job's new state: after it, a delete or a rename of the job's agent could
            # come first, and the ask for its status went to a name that no agent had.
            if update["state"] in ("done", "failed"):
                log("hub", f"server {name}: job {job} ({row['kind']} {row['agent']}) {update['state']}")
                team_plan_job(job, update["state"], update.get("detail"))     # owner API 1.214: a plan's job
                if row["kind"] in ("install", "prepare"):
                    status_now(row["agent"])
                    if update["state"] == "done" and update["step"] == "sign_in":
                        skipped = row["kind"] == "install" and (
                            row["runtime"] not in LOGIN_RUNTIMES
                            or bool(lifecycle.model_account(team_read(), agents().get(row["agent"])))
                            or bool(q1("SELECT 1 FROM mac_setups WHERE server=? AND agent=? AND "
                                       "(state IN ('add','waiting') OR ?<=updated)",
                                       (name, row["agent"], row["created"]))))
                        if not skipped:
                            # An install or a preparation always ends done at this step (server.py), with a sign-in that
                            # its service made itself (Codex), with one that a sign-in job of the hub made, or with none.
                            # This report closed the job, so no later reading finds it open (end_signed_in_waits): each
                            # agent beside it of the same OS user is asked here.
                            signed_in_beside(row["agent"])
                            # The report of the server's own service is an end of a sign-in too (Codex on a server
                            # has no sign-in job of the hub). It does not say whether a sign-in was made (sign_in_resumes).
                            sign_in_resumes(row["agent"], row["runtime"])
                if row["kind"] == "remove" and update["state"] == "done":
                    with transaction():
                        free_name(row["agent"])     # agent_remove: nothing of it is left on its server
        return self.json(200, {"ok": True, "state": update["state"]})

    def helper_trigger(self, agent, run_id):
        """A helper's result for one check run (owner API 1.8). The first accepted body and its answer are stored, so
        an identical retry gets the same answer; anything else for that run is refused."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        try:
            body = check_body(self.form())
        except ValueError as e:
            return self.json(400, refusal_body(e))
        stored = json.dumps(body, sort_keys=True)
        with LOCK:
            r = q1("SELECT * FROM trigger_runs WHERE id=?", (run_id,))
            t = trigger_row(r["trigger_id"]) if r else None
            if not t or not t["check_spec"] or runner_of(t) != agent:
                return self.json(404, {"error": "no such check run for this agent"})
            if r["result_body"] is not None:
                if r["result_body"] == stored:
                    return self.json(200, dict(json.loads(r["answer"]), replayed=True))
                return self.json(409, {"error": "this claim already has another result"})
            if r["state"] != "sent" or r["token"] != body["token"]:
                return self.json(409, {"error": "this claim is obsolete"})
            answer = check_result(t, r, body, now(), stored)
        return self.json(200, dict(answer, replayed=False))

    def helper_status(self, agent):
        """A helper's machine status report; the answer says whether an update is requested."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if len(self.body()) > 65536:
            return self.json(413, {"error": "status report is too large"})
        try:
            data = validate_status(self.form())
        except (ValueError, TypeError) as e:
            return self.json(400, {"error": f"invalid status report: {e}"})
        if secret_hit(json.dumps(data)):
            return self.json(422, {"error": "registered login refused"})
        tip = config_head()         # its git reads run here, before LOCK, where record_status finds them (machine_step)
        if tip:
            for takes in (False, True):
                machine_commit(tip, "agent", agent, data.get("revision"), takes=takes)
        with LOCK:
            # A delete or a rename holds this lock for its whole commit, so the name can leave while this report
            # waits for it. A report of a name that is gone writes nothing: its machine_status row would come back
            # after forget_removed_agents took it, for an agent added again under that name to inherit.
            if agent not in agents():
                return self.json(404, {"error": "unknown agent"})
            # A move takes the old machine's report away. One that waited here from before it would come back as the
            # word of the new machine, which then had the readings of the old one. So the caller is asked for again.
            if not self.allowed(agent):
                return                              # as each call of the old machine from the move on
            answer = record_status(agent, data)
        return self.json(200, dict(answer, ok=True))

    # ---- chat apps (owner features chat_apps and people)
    def bridge_allowed(self):
        """Every /bridge/* route (15.4): from the hub machine's address, with Authorization: Bearer <bridge.key>. Else
        403. The hub compares the key with the SHA-256 that it keeps."""
        want, src, token = hub_address()[0], self.client_address[0], self.bearer()
        digest = kv_get("bridge_key_sha256")
        if not want or src != want:
            log("hub", f"REFUSED a bridge call from {src}: not the hub machine")
            self.json(403, {"db": kv_get("db_id"), "error": "Only the computer running Founderizer can make this request."})
            return False
        if not token or not digest or not hmac.compare_digest(digest, hashlib.sha256(token.encode()).hexdigest()):
            log("hub", f"REFUSED a bridge call from {src}: no bridge key or a wrong one")       # never the key
            self.json(403, {"db": kv_get("db_id"), "error": "The connection key is missing or incorrect."})
            return False
        body_data = None
        if self.command == "POST" and getattr(self, "_raw", None) is not None and \
                self.route()[0] != ["bridge", "files"]:
            parsed = self._bridge_json_parsed()
            if isinstance(parsed, dict):
                body_data = parsed
        if not self.generation_ok(data=body_data, bridge=True):
            return False
        kv_set("bridge_seen", now())
        return True

    def bridge_body(self):
        """The JSON object of a bridge call, or None after a 400."""
        data = self._bridge_json_parsed()
        if not isinstance(data, dict):
            self.json(400, {"db": kv_get("db_id"), "error": "the body must be a JSON object"})
            return None
        if not self.generation_ok(data=data, bridge=True):
            return None
        return data

    def bridge_config(self):
        """GET /bridge/config: the accounts, the IDs that left the fleet, Pause all, the version, and the Discord chats
        of the last 7 days."""
        if not self.bridge_allowed():
            return
        with LOCK:
            conf = chat_apps()
            discord = sorted(aid for aid, acc in conf.items() if acc["app"] == "discord")
            rows = q(f"SELECT account, chat, msg_id, created FROM chat_in WHERE id IN (SELECT MAX(id) FROM chat_in WHERE "
                     f"created>? AND account IN ({','.join('?' * len(discord))}) GROUP BY account, chat) ORDER BY id",
                     (now() - 7 * 86400, *discord)) if discord else []
            removed = chat_removed()
            # A chat whose last message is from before an account of this ID left is the old bot's: the new bot does
            # not catch up on it.
            rows = [r for r in rows if r["created"] > removed.get(r["account"], 0)]
            # `removed` of an account: when an account of its ID last left the fleet (null: never). The list `removed`:
            # the IDs that left and that no account has now. The bridge ends the phone's link and deletes the session
            # of each one, and of an account whose `removed` changed under it (CHAT-APPS.md 18.4).
            result = {"db": kv_get("db_id"), "paused": chat_paused(), "version": chat_version(conf),
                      "accounts": [{"id": aid, "app": acc["app"], "label": acc["label"], "enabled": chat_enabled(acc),
                                    "removed": removed.get(aid)}
                                   for aid, acc in sorted(conf.items())],
                      "removed": sorted(aid for aid in removed if aid not in conf),
                      "chats": [{"account": r["account"], "chat": r["chat"], "last": r["msg_id"]} for r in rows]}
        return self.json(200, result, {"Cache-Control": "no-store"})

    def bridge_inbound(self):
        """POST /bridge/inbound: 200 with the result only after the commit; 400 for a bad body; 409 for an unknown
        account, whose message the bridge then lets go (channels.py)."""
        if not self.bridge_allowed():
            return
        data = self.bridge_body()
        if data is None:
            return
        try:
            m = inbound_message(data)
        except ValueError as e:
            return self.json(400, {"db": kv_get("db_id"), "error": str(e)})
        result = chat_inbound(m) if m["account"] in chat_apps() else None
        if result is None:
            # the bridge reads this text: an event of an account that is gone leaves its journal (channels.py)
            return self.json(409, {"db": kv_get("db_id"), "error": "unknown chat app account"})
        return self.json(200, {"db": kv_get("db_id"), "result": result})

    def bridge_out(self, query):
        """GET /bridge/out?wait=25: the queued items. It waits up to wait seconds (at most 50) without the lock."""
        if not self.bridge_allowed():
            return
        try:
            wait = max(0, min(int(query.get("wait") or 25), 50))
        except ValueError:
            return self.json(400, {"db": kv_get("db_id"), "error": "Enter the wait time in seconds."})
        deadline, files = now() + wait, query.get("files") == "1"      # files=1: this bridge sends files
        while True:
            since = TOPICS.seq("bridge")    # a queued item or the end of Pause all wakes it (WaitTopics)
            with LOCK:                      # one batch is read and taken at one time (chat_batch)
                items, full = chat_batch(now(), files=files)
            if items or STOPPING.is_set():      # a stop answers now (stop_serving)
                break
            if full:
                continue        # a full batch that gave nothing, such as expired typing items: the next one now
            if now() >= deadline:
                break
            TOPICS.wait(("bridge",), since, deadline - now())
        return self.json(200, {"db": kv_get("db_id"), "version": chat_version(), "items": items},
                         {"Cache-Control": "no-store"})

    def bridge_out_report(self, item_id):
        """POST /bridge/out/<id>: the bridge's result for a message item. A repeat of the same result is accepted."""
        if not self.bridge_allowed():
            return
        data = self.bridge_body()
        if data is None:
            return
        db = kv_get("db_id")
        state, parts, ids, error = (data.get("state"), data.get("parts", 0), data.get("platform_ids") or [],
                                    data.get("error"))
        if state == "sending":
            return self.bridge_out_begun(item_id, db)
        if state not in ("sent", "failed", "unknown") or isinstance(parts, bool) or not isinstance(parts, int) or \
                not 0 <= parts <= 100 or not isinstance(ids, list) or len(ids) > 100 or \
                not all(isinstance(i, str) and 1 <= len(i) <= 200 for i in ids) or \
                not (error is None or isinstance(error, str)):
            return self.json(400, {"db": db, "error": "give state sent, failed or unknown, parts (0 to 100), "
                                                      "platform_ids (texts) and error (text or null)"})
        with LOCK:
            r = q1("SELECT * FROM chat_out WHERE id=?", (item_id,))
            if not r:
                return self.json(404, {"db": db, "error": "no such outbound item"})
            if r["kind"] != "message":
                return self.json(409, {"db": db, "error": f"item {item_id} is a {r['kind']} item, done when given out"})
            if r["state"] not in ("sending", "unknown"):
                if r["state"] == state or (state == "sent" and r["state"] in ("delivered", "read")):
                    return self.json(200, {"db": db, "ok": True})
                return self.json(409, {"db": db, "error": f"item {item_id} is {r['state']}"})
            t0 = now()
            with transaction():
                DB.execute("UPDATE chat_out SET state=?, parts=?, platform_ids=?, error=?, updated=? WHERE id=?",
                           (state, parts, json.dumps(ids), error[:300] if error else None, t0, item_id))
                if parts > (r["parts"] or 0):
                    chat_count(r["account"], "parts", t0, parts - (r["parts"] or 0))
        return self.json(200, {"db": db, "ok": True})

    def bridge_out_begun(self, item_id, db):
        """POST /bridge/out/<id> {state: sending}: the bridge begins this message item now (CHAT-APPS.md 20), so its
        time starts now (chat_sweep). An item that the sweep had made unknown while it waited behind another item of
        its account is being sent after all: it is sending again. Any other state takes no such report."""
        with LOCK:
            r = q1("SELECT kind, state FROM chat_out WHERE id=?", (item_id,))
            if not r:
                return self.json(404, {"db": db, "error": "no such outbound item"})
            if r["kind"] != "message" or r["state"] not in ("sending", "unknown"):
                return self.json(409, {"db": db, "error": f"item {item_id} is {r['state']}"})
            if r["state"] == "unknown":
                with transaction():
                    DB.execute("UPDATE chat_out SET state='sending', error=NULL, begun=?, updated=? WHERE id=?",
                               (now(), now(), item_id))
            else:
                with area("quiet"), transaction():      # only a time that the owner never reads
                    DB.execute("UPDATE chat_out SET begun=? WHERE id=?", (now(), item_id))
        return self.json(200, {"db": db, "ok": True})

    def bridge_file(self, file_id, query):
        """GET /bridge/files/<id>?item=<item> (CHAT-APPS.md 20): the bytes of one file of an outbound message item, only
        while the bridge sends that item (sending, or unknown after its window) and only for a file that it names. The
        bridge checks the size and the SHA-256 that the item gave."""
        if not self.bridge_allowed():
            return
        db = kv_get("db_id")
        if not re.fullmatch(r"[1-9][0-9]{0,17}", file_id) or not re.fullmatch(r"[1-9][0-9]{0,17}",
                                                                                str(query.get("item") or "")):
            return self.json(400, {"db": db, "error": "give the file's id in the path and the item's id as item"})
        r = q1("SELECT kind, state, files FROM chat_out WHERE id=?", (int(query["item"]),))
        if not r or r["kind"] != "message" or r["state"] not in ("sending", "unknown") or \
                int(file_id) not in json.loads(r["files"] or "[]"):
            return self.json(404, {"db": db, "error": "Couldn’t find this file in the message being sent."})
        row = q1("SELECT * FROM attachments WHERE id=?", (int(file_id),))
        data = attachment_bytes(row) if row else None
        if data is None:
            return self.json(410, {"db": db, "error": "This file is no longer available in Founderizer."})
        return self.send(200, data, row["mime"], {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                                  "X-Fleet-SHA256": row["sha256"]})

    def bridge_file_upload(self, query):
        """POST /bridge/files (CHAT-APPS.md 8.1; the owner, 20 November 2026: "pictures and files sohuld be allowed!"):
        one file of a message that a person or the owner sent through a chat app, its bytes as the body and its fields
        in the query, before the bridge posts the message itself. The hub stores bytes only for a sender whose message
        it would store now (chat_file_welcome, under the lock before it stores a byte, and again in the transaction of
        the row: a refusal there leaves a file that no row names, which the sweep removes), with the checks of the
        owner's own uploads (chat_file_in_check). An empty body is 415, a fault of the file.
        The same file of the same message again is the same row (bridge_file_key), so a bridge that tries again after
        a lost answer makes no second one, and a row that no message took yet counts its hour again from then. With
        check=1 and no body, it answers only whether it would take a file of this sender now (200 welcome, or the
        403 or 409), so that the bridge fetches nothing for a sender whose files the hub refuses. The
        message's route takes its files by that key (bridge_file_rows); a file that no message takes goes with the
        sweep after an hour. The bridge sends up no file of a group's message. The log never names the file."""
        if not self.bridge_allowed():
            return
        db = kv_get("db_id")

        def field(key, need=True):
            v = query.get(key)
            if v in (None, "") and not need:
                return None
            if not isinstance(v, str) or not 1 <= len(v) <= 200 or CONTROL.search(v):
                raise ValueError(f"{key} must be an ID of 1 to 200 characters" + ("" if need else ", or none"))
            return v
        try:
            account, msg_id, sender = field("account"), field("message"), field("sender")
            alt = field("sender_alt", need=False)
            n = int(str(query.get("n") or ""))
            if not 1 <= n <= CHAT_FILES_IN:
                raise ValueError(f"n must be 1 to {CHAT_FILES_IN}")
        except ValueError as e:
            return self.json(400, {"db": db, "error": str(e)})
        mime = str(query.get("mime") or "").split(";", 1)[0].strip().lower()
        mime = mime if MIME_TOKEN.fullmatch(mime) else "application/octet-stream"     # any type comes, as data
        t0 = now()
        with LOCK:
            acc = chat_apps().get(account)
            why = chat_file_welcome(account, acc, sender, alt, t0) if acc else None
        if acc is None:
            return self.json(409, {"db": db, "error": "unknown chat app account"})
        if why:
            return self.json(403, {"db": db, "code": "not_welcome", "error": f"not taken: {why}"})
        if query.get("check") == "1":   # the bridge asks before it fetches a byte from the chat app: no stranger's
            return self.json(200, {"db": db, "welcome": True})      # file costs a download or a wait of the others
        data = self.body()
        if not data:            # a fault of the file and not of the call: the bridge says it as refused
            return self.json(415, {"db": db, "error": "The file is empty."})
        raw, mime = str(query.get("name") or "")[:200], inbound_picture_type(data, mime)
        name, key = inbound_file_name(raw, mime), bridge_file_key(account, msg_id, n)
        try:
            # the name goes to the agent as it is, in the one-time download line: the rule of a message's words is
            # its rule too (until 21 November 2026 it was not searched: the area Hub core's review)
            if secret_hit(raw, name):
                raise Refusal(422, code="login_as_file")
            chat_file_in_check(data, mime)
        except Refusal as e:
            return self.json(e.status, dict(refusal_body(e), db=db))
        if mime in ATTACH_OFFICE and inbound_office_active(data, mime):     # owner API 1.361
            name += ".txt"
        digest = attachment_write(data, mime)
        aid = replayed = why = None
        with transaction():         # the answer goes after the commit, never from inside it
            old = DB.execute("SELECT id, message, cm FROM attachments WHERE request_id=?", (key,)).fetchone()
            acc = chat_apps().get(account)
            if old:
                aid, replayed = old["id"], True
                if old["message"] is None and old["cm"] is None:     # not taken yet: its hour counts from this try
                    DB.execute("UPDATE attachments SET created=? WHERE id=?", (now(), aid))
            else:
                why = "the account left the fleet" if acc is None else \
                    chat_file_welcome(account, acc, sender, alt, now())
                if not why:
                    aid = DB.execute("INSERT INTO attachments(id,request_id,name,mime,size,sha256,created,client,"
                                     "device) VALUES(?,?,?,?,?,?,?,?,?)",
                                     (unused_id("attachments"), key, name, mime, len(data), digest, t0,
                                      f"fleet-channels/1/{account}", NO_OWNER_PLACE)).lastrowid
        if why:
            return self.json(403, {"db": db, "code": "not_welcome", "error": f"not taken: {why}"})
        if not replayed:
            log("hub", f"chat file A-{aid} {mime} {len(data)} bytes from {account}")     # never its name
        return self.json(200, {"db": db, "id": aid, "replayed": bool(replayed)})

    def bridge_receipt(self):
        """POST /bridge/receipt: delivered or read for the items that have those platform IDs. Never a step back."""
        if not self.bridge_allowed():
            return
        data = self.bridge_body()
        if data is None:
            return
        db, account, ids, kind = kv_get("db_id"), data.get("account"), data.get("ids"), data.get("type")
        if not isinstance(account, str) or kind not in ("delivered", "read") or not isinstance(ids, list) or \
                len(ids) > 100 or not all(isinstance(i, str) for i in ids):
            return self.json(400, {"db": db, "error": "give account, ids (texts) and type delivered or read"})
        rank = {"unknown": 0, "sent": 0, "delivered": 1, "read": 2}
        with LOCK:
            t0 = now()
            for r in q("SELECT id, state, platform_ids FROM chat_out WHERE account=? AND kind='message' AND platform_ids "
                       "IS NOT NULL AND state IN ('unknown','sent','delivered') AND updated>?", (account, t0 - 7 * 86400)):
                if set(json.loads(r["platform_ids"])) & set(ids) and rank[kind] > rank[r["state"]]:
                    q("UPDATE chat_out SET state=?, error=NULL, updated=? WHERE id=?", (kind, t0, r["id"]))
        return self.json(200, {"db": db, "ok": True})

    def bridge_status(self):
        """POST /bridge/status: the state of each account, at each change and every 60 seconds."""
        if not self.bridge_allowed():
            return
        data = self.bridge_body()
        if data is None:
            return
        db, rows, code = kv_get("db_id"), data.get("accounts"), data.get("code")
        if code is not None and not (isinstance(code, str) and re.fullmatch(r"[0-9a-f]{64}", code)):
            return self.json(400, {"db": db, "error": "code must be the SHA-256 of the bridge's code"})

        def text(v):
            return v is None or (isinstance(v, str) and len(v) <= 300)
        if not isinstance(rows, list) or len(rows) > 64 or not all(
                isinstance(a, dict) and isinstance(a.get("id"), str) and a.get("state") in CHAT_STATES and
                text(a.get("user")) and text(a.get("name")) and text(a.get("error")) and
                (a.get("application_id") is None or (isinstance(a["application_id"], str) and
                                                     re.fullmatch(r"\d{1,30}", a["application_id"]))) for a in rows):
            return self.json(400, {"db": db, "error": "accounts must be a list of {id, state, user, name, application_id, "
                                                      "error}"})
        with LOCK:
            if code:        # a bridge that sends it restarts by itself when a release changes its code
                kv_set("bridge_code", code)
            t0 = now()
            fields = ("state", "user", "name", "application_id", "error")
            known = {r["account"]: tuple(r[k] for k in fields) for r in q("SELECT * FROM chat_status")}
            news = any(a["id"] in chat_apps() and known.get(a["id"]) != tuple(a.get(k) for k in fields) for a in rows)
            with area("state" if news else "quiet"), transaction():      # its time keeps moving, quietly
                for a in rows:
                    if a["id"] in chat_apps():
                        DB.execute("INSERT INTO chat_status(account,state,user,name,application_id,error,at) "
                                   "VALUES(?,?,?,?,?,?,?) ON CONFLICT(account) DO UPDATE SET state=excluded.state, "
                                   "user=excluded.user, name=excluded.name, application_id=excluded.application_id, "
                                   "error=excluded.error, at=excluded.at",
                                   (a["id"], a["state"], a.get("user"), a.get("name"), a.get("application_id"),
                                    a.get("error"), t0))
        return self.json(200, {"db": db, "ok": True})

    def bridge_places(self):
        """POST /bridge/places (CHAT-APPS.md 19.5): a Telegram bot joined, left or changed in a group or a channel, or a
        group became a supergroup. 200 after the write; 400 for a bad body; 409 for an account that is not a Telegram
        account of the fleet, which the bridge then lets go."""
        if not self.bridge_allowed():
            return
        data = self.bridge_body()
        if data is None:
            return
        db = kv_get("db_id")
        try:
            place = telegram_place_body(data)
        except ValueError as e:
            return self.json(400, {"db": db, "error": str(e)})
        with LOCK:
            if not telegram_account(place["account"]):
                return self.json(409, {"db": db, "error": "unknown Telegram account"})
            telegram_place_write(place, now())
        return self.json(200, {"db": db, "ok": True})

    def bridge_link(self):
        """POST /bridge/link: the link state and the current QR text of a WhatsApp account."""
        if not self.bridge_allowed():
            return
        data = self.bridge_body()
        if data is None:
            return
        db, account, state, qr, expires, error = (kv_get("db_id"), data.get("account"), data.get("state"),
                                                  data.get("qr"), data.get("expires"), data.get("error"))
        if not isinstance(account, str) or state not in LINK_STATES or not (qr is None or (isinstance(qr, str) and
                                                                                         len(qr) <= 8192)) or \
                not (expires is None or (not isinstance(expires, bool) and isinstance(expires, (int, float)))) or \
                not (error is None or isinstance(error, str)):
            return self.json(400, {"db": db, "error": "give account, state (waiting, linked, logged_out or error), qr, "
                                                      "expires and error"})
        if (chat_apps().get(account) or {}).get("app") != "whatsapp":
            return self.json(409, {"db": db, "error": "unknown WhatsApp account"})
        q("INSERT INTO chat_link(account,state,qr,expires,error,at) VALUES(?,?,?,?,?,?) ON CONFLICT(account) DO UPDATE SET "
          "state=excluded.state, qr=excluded.qr, expires=excluded.expires, error=excluded.error, at=excluded.at",
          (account, state, qr, expires, error[:300] if error else None, now()))
        return self.json(200, {"db": db, "ok": True})

    def helper_conversation_start(self, agent, cid):
        """POST /helper/conversations/<agent>/<id>/start: the helper asks for everything that the locked window C-<id>
        needs (CHAT-APPS.md 9.4). It answers with a credential that works for this one conversation. The answer is
        made under the lock and sent after it, as the frame of a task's screen is (ui_desktop).

        The prompt of a closed window carries the last messages of its conversation, up to CONVERSATION_PROMPT_MAX
        characters, and json.dumps writes each character that is not ASCII as 6 bytes or more: a full recap in Russian
        made an answer of 72 KB, and one in Chinese 83 KB. The write of an answer ends only when the kernel has room
        for all of its bytes, and it gets that room at the pace of the reader. Measured on 10 November 2026 on Linux
        with a round trip of 60 ms, as the owner's Mac has: a new connection took an answer of 36 KB at once, and an
        answer of 46 KB waited one round trip. While the write was inside the lock, a start held the lock 0.07 s
        (72 KB) and 0.13 s (83 KB), and 3.2 to 3.4 s with a reader that took no bytes for 2 s. The hub sets no time-out
        on its sockets, so a reader that stopped reading held the lock until its connection ended. The answer holds
        nothing that another thread changes: strings, and lists and dicts that conversation_start makes new."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if os_user_held(agent):         # one OS user for each agent: no session of it starts (the manager is never held)
            return self.refuse(agent, "os_user_shared", f"{shown_role(agent)} {os_user_hold_reason(agent)}, "
                                                        f"so no session of it starts until it runs in a user "
                                                        f"account of its own")
        heads = open_heads(agent)           # P4, read before LOCK: a conversation's start never waits for it
        try:
            with LOCK:
                answer = conversation_start(agent, cid)
                answer = dict(answer, **heads) if isinstance(answer, dict) else answer
        except Refusal as e:
            return self.json(e.status, refusal_body(e))
        return self.json(200, answer, {"Cache-Control": "no-store"})

    def helper_desktop(self, agent, task_id, data, write=False):
        """GET and POST /helper/desktop/<agent>/T-<id>: the worker asks if somebody watches its task, and sends a
        frame. The answer goes out after the lock, as the owner's does (ui_desktop)."""
        if agent not in agents() or not address_of(agent):
            return self.json(403, {"error": "worker address is not configured"})
        if not self.allowed(agent):
            return
        try:
            with LOCK:
                task, key = self.desktop_task(task_id, data.get("generation"), data.get("attempt"), agent)
                if write:
                    DESKTOP.put(key, data.get("frame", {}), now())
                watching = DESKTOP.watching(key, now())
        except DesktopWaits:        # the server's reading says "not ready" now: nobody watches, and the worker asks on
            return self.json(200, {"watching": False, "now": now()}, {"Cache-Control": "no-store"})
        except ToolError as e:
            return self.json(409, refusal_body(e))
        except (ValueError, TypeError, KeyError):
            return self.json(400, {"error": "invalid desktop frame"})
        # `now`: the hub's clock, for a publisher that puts its frames' times on it (desktop.Publisher, hub_clock)
        return self.json(200, {"watching": watching, "now": now()}, {"Cache-Control": "no-store"})

    def blobs_in(self, parts):
        """PUT (or POST) /helper/blobs/<agent>/<sha256>, from that agent's helper with its key, and /ui/blobs/<sha256>,
        from the owner's computer: one blob's bytes, `Content-Length` of them, read in pieces of BLOB_PIECE into the
        hub's store, sealed as they come (BlobWriter), never whole in memory, and kept only when their SHA-256 is the
        name and their size is the length. The caller is checked before a byte of the body is read; a refusal ends the
        connection with the body unread. A blob that the store holds already is read, sealed and written again all the
        same, and counts towards a helper's room (blob_room) as a new one does: so a helper that names a blob of its
        task's folder (helper_outputs) holds its bytes, also when another one sent the same bytes first (blob_held);
        the answer, its time and the room are the same whether the hub held these bytes or not, so that no upload tells
        a helper whether an owner's knowledge file or another task's file holds them (the R15 second reader's M1, 1
        December 2026), and nor does a later send that names it (BLOB_HELD_LIFE); and the blob's time is new, sealed
        with the store's key now. A helper's bytes are counted while they come (BytesFacts), for the search of its send
        (helper_outputs). {"sha256", "bytes", "stored"}: stored is always true."""
        helper = parts[:1] == ["helper"]
        if len(parts) != (4 if helper else 3):
            return self.json(404, {"error": "not found"})
        agent, sha = (parts[2], parts[3]) if helper else (None, parts[2])
        if helper:
            if agent not in agents():
                return self.json(404, {"error": "unknown agent"})
            if not self.allowed(agent):
                return
            if os_user_held(agent):         # one OS user for each agent: a sibling could hold this key
                return self.refuse(agent, "os_user_shared", f"{shown_role(agent)} {os_user_hold_reason(agent)}, "
                                                            f"so the hub gives it no credential until it runs in a "
                                                            f"user account of its own")
        elif not self.ui_allowed():
            return
        try:
            n = int(self.headers.get("Content-Length") or "-1")
        except ValueError:
            n = -1
        if not (isinstance(sha, str) and BLOB_SHA.fullmatch(sha)):
            return self.json(400, {"error": "a blob is named by the SHA-256 of its bytes: 64 characters 0-9 and a-f"})
        if n < 0:
            return self.json(411, {"error": "a blob's bytes need their Content-Length"})
        if n > BLOB_MAX:
            return self.json(413, {"error": f"a stored file is at most {BLOB_MAX // MIB} MiB"})
        # A blob's bytes are a file's body (R11, do_POST): they take a place of the uploads (HubServer.upload_slots), or
        # get 503 at once, and come whole within BODY_MOST seconds and one more for each UPLOAD_RATE bytes, each read
        # BODY_IDLE seconds at most. Else a client that sent a blob a byte now and then held its place for as long as
        # it went on, outside the uploads' share of the places.
        held = getattr(self.server, "upload_slots", None) if n else None
        if held is not None and not held.acquire(blocking=False):
            return self.busy_refused("an upload got 503: as many files come as the hub lets come")
        kept = self.connection.gettimeout()
        facts = BytesFacts() if helper else None
        try:
            ends = time.monotonic() + BODY_MOST + n // UPLOAD_RATE

            def read(most):
                wait = min(BODY_IDLE, ends - time.monotonic())
                if wait <= 0:
                    return b""              # not whole in its time: it ends as a body that its client cut
                try:
                    self.connection.settimeout(wait)
                    piece = self.rfile.read1(most)      # what came, and never a wait for more
                except OSError:
                    return b""
                if facts is not None:
                    facts.update(piece)
                return piece
            if helper:
                try:
                    blob_room(agent, n, now())
                except BlobFault as e:
                    return self.json(e.status, refusal_body(e))
            try:
                blob_put_stream(read, n, sha)
            except BlobFault as e:
                if e.status == 400 and "ended" in str(e):
                    return None             # the client went before its last byte: no answer reaches it
                self.close_connection = e.status != 400
                return self.json(e.status, refusal_body(e))
        finally:
            if held is not None:
                held.release()
            with contextlib.suppress(OSError):
                self.connection.settimeout(kept)
        self.close_connection = False
        if helper:
            blob_held_add(agent, sha, facts.done(), now())
            log(agent, f"sent a file of {n} bytes to the hub's store")
        else:
            log("owner", f"sent a file of {n} bytes to the hub's store")
        return self.json(200, {"sha256": sha, "bytes": n, "stored": True})

    def blob_out(self, sha, fault_words="not found"):
        """One blob's plain bytes as the answer, piece by piece (blob_pieces), with its length from its header: never
        whole in memory. The first piece is opened before the head goes, so a blob that does not open is an error
        answer; a fault after the head ends the connection, and the client sees an answer shorter than its length."""
        size = blob_size(sha)
        pieces = blob_pieces(sha)
        try:
            first = next(pieces)
        except BlobFault as e:
            return self.json(404 if e.status == 404 else e.status, {"error": fault_words if e.status == 404 else
                                                                    str(e)})
        except StopIteration:
            first = b""
        self.answered = True
        self.send_response(200)
        for k, v in (("Content-Type", "application/octet-stream"), ("Content-Length", str(size)),
                     ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")):
            self.send_header(k, v)
        self.head_and_body_out(b"")
        if self.command == "HEAD":
            return
        try:
            self.wfile.write(first)
            for piece in pieces:
                self.wfile.write(piece)
        except (BlobFault, OSError):
            self.close_connection = True    # a cut answer, never one that reads as whole

    def helper_reader(self, agent):
        """The checks of a helper route that gives the bytes of a stored file (GET /helper/blobs, GET /helper/outputs;
        the Door area's MUST M5 of the knowledge store's design): the agent's machine and its key (allowed), a key that
        the agent has registered, never the address alone of a key-less agent, and the hold of an OS user that more
        than one agent shares. True when the caller may read; else the answer went."""
        if agent not in agents():
            self.json(404, {"error": "unknown agent"})
            return False
        if not self.allowed(agent):
            return False
        if agent_key(agent) is None:        # the address rule of a key-less agent gives no stored file
            self.refuse(agent, "key_required", f"{agent} has no registered agent key, so the hub gives its helper no "
                                               f"stored file")
            return False
        if os_user_held(agent):             # one OS user for each agent: a sibling could hold this key
            self.refuse(agent, "os_user_shared", f"{shown_role(agent)} {os_user_hold_reason(agent)}, so the hub "
                                                 f"gives it no credential until it runs in a user account of its own")
            return False
        return True

    def helper_blob(self, agent, sha):
        """GET /helper/blobs/<agent>/<sha256> (R15): one blob of the hub's store for that agent's helper, with its key,
        only when the agent may read it (blob_readable): an owner's knowledge file that it may use, or a file of a task
        whose files a session of it that no person drives reads. The same 403 for a blob that it may not read and for one
        that is not there, so that a name says nothing."""
        if not self.helper_reader(agent):
            return
        no_file = "This agent can't access this file through Founderizer."      # one sentence for both answers
        if not (isinstance(sha, str) and BLOB_SHA.fullmatch(sha)) or not blob_readable(agent, sha):
            return self.json(403, {"error": no_file})
        return self.blob_out(sha, no_file)

    def helper_knowledge(self, agent):
        """GET /helper/knowledge/<agent>: {"files": {path: text}}, the owner's knowledge files that the agent's profile
        lists, as read_knowledge gives their text, for that agent's helper, with its key. A session that reads no file
        has them in its start (fleet.knowledge_texts), and since R15 no checkout holds them. 503 while the profile, the
        list or a file cannot be read: the helper tries the start again, so no session works without the owner's
        words."""
        if not self.helper_reader(agent):
            return
        try:
            listed = agent_owner_knowledge(agent, kit_revision(fresh=True), strict=True, customer_session=True)
        except KitUnread:
            return self.json(503, {"error": "this agent's profile cannot be read now"})
        catalog = knowledge_entries()
        if isinstance(catalog, UnreadCatalog):
            return self.json(503, {"error": "the list of the knowledge files cannot be read now"})
        owner = [k for k in catalog if k["scope"] == "owner" and k["path"] in listed]
        # a reviewer's start has a file whose text comes from a web page by its name and the reason alone, so that its
        # helper does not report it as missing (Release, 5 December 2026)
        replaced = {k["path"] for k in owner if page_sourced(k)} if is_reviewer(agent) else set()
        files = {k["path"]: REVIEWER_PAGE_TEXT.format(path=k["path"]) if k["path"] in replaced else knowledge_text(k)
                 for k in owner}
        unread = sorted(path for path, text in files.items() if text is None)
        if unread:
            return self.json(503, {"error": f"{', '.join(unread)} cannot be read now"})
        pages = sorted(k["path"] for k in owner if page_sourced(k) and k["path"] not in replaced)
        return self.json(200, {"files": {path: mask_secrets(text) for path, text in files.items()}, "page": pages})

    def helper_knowledge_missing(self, agent):
        """POST /helper/knowledge/<agent> {"missing": [path]}: a start of the agent lacks these knowledge files, which
        its profile lists (fleet.knowledge_texts). The log and the manager hear each file once for each release, and
        the manager's word waits for its next read (LATER_SAY). A file that the fleet has is a fault of the code, which
        diagnostics.py counts, so that an error report carries it. In December 2026 an agent worked three days without
        the owner's rules, and no record said so."""
        if not self.helper_reader(agent):
            return
        missing = self.form().get("missing")
        if not isinstance(missing, list):
            return self.json(400, {"error": "missing is a list of knowledge files"})
        listed = agent_owner_knowledge(agent, kit_revision(fresh=True), customer_session=True)
        catalog, code, lost = knowledge_entries(), diagnostics.code_id(), []
        has = {k["path"] for k in catalog}
        if not isinstance(catalog, UnreadCatalog):      # not now: the next start says it
            with LOCK, transaction():
                kept = json.loads(kv_get(f"start_lacks:{agent}") or "{}")
                told = kept.get("told") if kept.get("code") == code else []
                new = [p for p in listed if p in missing and p not in told] if agent in agents() else []
                lost = [p for p in new if p in has]
                said = [f"{path} (the fleet has the text: read_knowledge gives it, and the fault is in its code)"
                        if path in has else f"{path} (the fleet has no such file)" for path in new]
                if new:
                    kv_set(f"start_lacks:{agent}", json.dumps({"code": code, "told": told + new}))
                    said = f"a session started without a knowledge file that its profile lists: {'; '.join(said)}"
                    log(agent, said)
                    emit(manager_name(), "say", f"[hub] {agent}: {said}.", extra=LATER_SAY)
        if lost:
            try:
                raise LookupError("a start lacks a knowledge file that the fleet has")
            except LookupError:
                diagnostics.record("hub")
        return self.json(200, {})

    def helper_task_files(self, agent, ref):
        """GET /helper/outputs/<agent>/T-<id> (R15; fleet.py fetch-output): the list of a task's delivered files,
        {"task", "stored", "files": [{path, sha256, bytes}]}, for that agent's helper, with its key, by read_output's
        rule for a session that no person drives (task_files_readable). stored false: a task of before R15, whose
        files are on the configuration ref, in the agent's own checkout. `lost`, when there are such: the paths whose
        bytes the copy that this hub was restored from did not hold (outputs_not_copied), which `files` leaves out."""
        if not self.helper_reader(agent):
            return
        tid = int(ref[2:]) if isinstance(ref, str) and re.fullmatch(r"T-[1-9][0-9]{0,17}", ref) else None
        t = read_row("SELECT * FROM tasks WHERE id=?", (tid,)) if tid else None
        if not task_files_readable(agent, t):
            return self.json(403, {"error": OUTPUT_KEPT.format(ref=ref if tid else "This")})
        stored = outputs_stored(tid)
        lost = outputs_lost(tid) if stored else set()
        files = [{"path": path, "sha256": sha, "bytes": size} for path, (sha, size) in outputs_rows(tid).items()
                 if path not in lost] if stored else []
        return self.json(200, {"task": tref(tid), "stored": stored, "files": files,
                               **({"lost": sorted(lost)} if lost else {})})

    def helper_fresh(self, agent, task):
        """Plan P9.10 (helper feature fresh_tasks): the helper found the session of a task window cold, grown past its
        start or on another runtime, model or effort when a message came for it, so the task starts fresh in a new
        attempt (fresh_attempt) instead. 409 with the reason when what its session holds open would be lost, and the
        helper then tells the session as before."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        body = self.form() if self.body() else {}
        try:
            tid, attempt = parse_task(task), int(body.get("attempt"))
        except (ToolError, TypeError, ValueError):
            return self.json(400, {"error": "a task window and its attempt"})
        why = text_field(body.get("why"), 300, False) or "cold"
        with LOCK:
            t = q1("SELECT * FROM tasks WHERE id=? AND owner=?", (tid, agent))
            if not t:
                return self.json(404, {"error": f"{agent} has no {tref(tid)}"})
            refused = fresh_refusal(t, attempt)
            if refused:
                return self.json(409, {"error": refused})
            # owner feature need_takeover: the session that asked for a take-over keeps its work until it read the
            # owner's answer, also when that answer comes long after; the say event of every answer route carries the
            # item (extra.takeover). Only here: the hub's own recoveries (fresh_refusal's other callers) are not held.
            if q1("SELECT 1 FROM needs WHERE kind='takeover' AND answer IS NULL AND takeover_task=? LIMIT 1", (tid,)) \
                    or q1("SELECT 1 FROM events WHERE agent=? AND task=? AND kind='say' AND read_at IS NULL AND "
                          "json_extract(extra, '$.takeover') IS NOT NULL LIMIT 1", (agent, tid)):
                return self.json(409, {"error": "its request for a take-over waits for the owner's answer"})
            return self.json(200, {"attempt": fresh_attempt(t, why)})

    def helper_dialog(self, agent, task):
        """The helper found a question on a session's own screen and did not type over it. kind (plan C2, the screen
        watch): "shown" when it appeared, "gone" when it went, each told once; none is a helper without the watch,
        which tells only when a message waits to be typed, and again each minute for the manager. "frozen" and
        "moving" are the same watch's running screen that stopped moving, and its moving again.

        Runtime gaps C1, from a helper with stuck_screens: "limit" is the runtime's usage-limit menu, which the hold
        of the limit covers, and "closed" the manager's session that its helper closed for a question on its screen.
        attempt is the attempt of the task window that the helper read, so a late word of an earlier window changes
        nothing, and still says with "shown" that nothing moved since the question showed (screen_attempt).

        Owner-contact plan B3, for the manager's window: "start_failed" says that its helper's own start of the
        standing session failed twice in a row, and "untaken" with fresh that its helper starts a fresh session for
        the line that it reports (manager_flag_update). "untaken" with error, {"code", "message"}: the error of its
        provider at which the session's newest turn ended, which the owner's warning then names (untaken_error).

        "claude_env" (the owner's hardening spec of 7 December 2026, item 2, fleet.report_claude_env): the names of
        the env map of the machine user's ~/.claude.json, which the start of the window `task` gives as empty or with
        the session's own value (names, at most CLAUDE_ENV_NAMES, and how many more), or refused: the helper's words
        of a start that the file refused. Names only, never a value: the hub's log says them, and the newest of each
        agent stays (claude_env:<agent>).

        "start_failed" and "conversation_failed" with waits "sign_in" (helper feature signin_renew) are no failure: the
        start left the hub just before a renewal of the agent's sign-in began to hold its work (renewal_waits), and
        the helper did not take the event, which goes out again after the hold. So nobody hears it, no try and no loss
        counts, and only the log keeps it.

        "undelivered" is the word of a helper of release 2026.11.399 only, for an owner chat whose line it could
        not type at ten polls in a row. The hub takes it and keeps nothing of it: the hub itself says when an owner's
        chat message is late, by its own clock (chat_late_sweep), and a helper of this version sends no such word."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        body = self.form() if self.body() else {}
        kind, seen, still = body.get("kind"), body.get("attempt"), body.get("still")
        if kind not in (None, "shown", "gone", "untaken", "start_failed", "frozen", "moving", "limit", "closed",
                        "undelivered", "conversation_failed", "claude_env"):
            return self.json(400, {"error": "kind is shown, gone, untaken, start_failed, frozen, moving, limit, "
                                            "closed, undelivered, conversation_failed or claude_env"})
        if kind == "claude_env":
            return self.helper_claude_env(agent, task, body)
        if body.get("waits") is not None:
            if body["waits"] != "sign_in" or kind not in ("start_failed", "conversation_failed"):
                return self.json(400, {"error": "waits is sign_in, and only with start_failed or conversation_failed"})
            start_waits_told(agent, task)
            return self.json(200, {})
        if seen is not None and (isinstance(seen, bool) or not isinstance(seen, int) or seen < 1) or \
                still is not None and not isinstance(still, bool):
            return self.json(400, {"error": "attempt is a whole number of 1 or more, and still is true or false"})
        fresh = body.get("fresh")
        if fresh is not None and not isinstance(fresh, bool):
            return self.json(400, {"error": "fresh is true or false"})
        turn_error = untaken_error(body.get("error"))       # the words of the manager's flag (manager_flag_update)
        manager_window = agent == manager_name() and task == "manager"
        if kind == "start_failed" and manager_window:
            # B3: the manager's down flag rings the owner from here on (manager_flag_update)
            why = text_field(self.form().get("reason"), 300, False)
            with area("quiet"):
                kv_set("mgr_start_failed", now())
                kv_set("mgr_start_failed_why", why or None)     # the manager_down warning's detail (health_view)
                # the count of its tool listings now: a later one ends the run of failed starts (manager_flag_update),
                # which is this manager's alone
                kv_set("mgr_start_failed_listed", int(kv_get(f"listed:{agent}:manager") or 0))
                kv_set("mgr_start_failed_agent", agent)
            log("hub", f"{agent}'s helper could not start the manager session, twice in a row" + (f": {why}" if why
                                                                                                    else ""))
            manager_flag_update(now())
            return self.json(200, {})
        if kind == "start_failed":
            # plan C6: why the start of a task's session failed, once for each distinct reason: kept for the loss
            # that it causes, and told to the requester once
            why = text_field(self.form().get("reason"), 300, False)
            try:
                tid = parse_task(task)
            except ToolError:
                return self.json(200, {})
            if body.get("final") is True:
                # The design "Only the hub's own commits steer a machine" (P4, owner API 1.402): the helper's word that
                # this start can never come (a steering file of the hub's own tip fails its hash in its checkout's
                # object store, the same at each try). Only the JSON true is the word: any other value is a start_failed
                # as before. It names its attempt, and it ends that attempt's task of this agent only while no session
                # of the attempt started: no ack of its start event (the helper acks a start after its window runs,
                # which comes after the check of the hashes) and no call of its session on its own route
                # (attempts.started). An ended task stays as it is, and a word with no reason ends nothing.
                if seen is None:
                    return self.json(400, {"error": "a final start_failed names its attempt"})
                with LOCK:
                    t = q1("SELECT * FROM tasks WHERE id=? AND owner=?", (tid, agent)) \
                        if re.fullmatch(r"T-[1-9][0-9]{0,17}", task) else None
                    ran = t and (q1("SELECT 1 FROM attempts WHERE task=? AND attempt=? AND started IS NOT NULL",
                                    (tid, seen)) or
                                 q1("SELECT 1 FROM events WHERE agent=? AND kind='task' AND task=? AND helper_ack IS "
                                    "NOT NULL AND COALESCE(json_extract(extra, '$.attempt'), 1)=?", (agent, tid, seen)))
                    # and only for a start that an answer handed to the helper: a key of the agent's could else end
                    # each task of it whose start waits (a queue, a hold, a limit)
                    handed = t and q1("SELECT 1 FROM events WHERE agent=? AND kind='task' AND task=? AND handed IS NOT "
                                      "NULL AND COALESCE(json_extract(extra, '$.attempt'), 1)=?", (agent, tid, seen))
                    if t and t["state"] not in TERMINAL and why and seen == t["attempt"] and handed and not ran:
                        said = why.rstrip(". ").replace('"', "'")
                        # B5's way up (Q1m): an answer task whose question still waits on it is a start that its
                        # holder cannot have, as at answer_start_failed's last try: its question goes up the line,
                        # or its card stays with the owner and only the card's wait for a reply ends (answer_lost)
                        place = answer_start_refused(tid, "cannot") if answer_question_of(tid) is not None \
                            else None
                        if place is not None:
                            log("hub", f"{tref(tid)} cannot start on {agent}, its helper says for good: {said}")
                            if place == "card":
                                answer_lost(t, now())
                        elif w1_run_task(t):    # as mint_refused: its person reads their own line, not these words
                            w1_run_end(tid, f'Its session did not start. Its helper says: "{said}"')
                        elif (secret_wait(tid) or q1("SELECT 1 FROM questions WHERE task=? AND answer IS NULL AND "
                                                     "assumed IS NULL LIMIT 1", (tid,))) and \
                                q1("SELECT 1 FROM attempts WHERE task=? AND attempt=? AND reason=?",
                                   (tid, seen, PARK_MESSAGE)):
                            # Only a message started this session, and the task still waits for an answer (liveness):
                            # without that message it would wait on with no start, so this one ends as a session that
                            # was lost before its read, whose bound and word to the requester hold here too. The start
                            # for the answer itself ends the task, when it cannot come either.
                            kv_set(f"start_failed:{tid}", said)
                            kv_set(f"start_failed:{tid}:attempt", seen)
                            q("UPDATE events SET helper_ack=? WHERE agent=? AND kind='task' AND task=? AND helper_ack "
                              "IS NULL AND COALESCE(json_extract(extra, '$.attempt'), 1)=?", (now(), agent, tid, seen))
                            log("hub", f"{tref(tid)} cannot start on {agent} for a message, its helper says for good: "
                                       f"{said}. It waits on")
                        else:
                            start_never_comes(
                                t, f'failed: the session of {agent} did not start. Its helper says: "{said}"',
                                f"{tref(tid)} failed: its session cannot start on {agent}: {said}", tell=True)
                return self.json(200, {})
            t = q1("SELECT * FROM tasks WHERE id=? AND owner=?", (tid, agent))
            if t and answer_question_of(tid) is not None:
                with LOCK:          # B5's way up: each try that failed, which its helper marks (report_start)
                    t = q1("SELECT * FROM tasks WHERE id=?", (tid,))
                    if body.get("tried") is True and seen == t["attempt"] and t["state"] not in TERMINAL and why:
                        answer_start_failed(t, why, now())
                return self.json(200, {})
            # once for each attempt and reason (T-8943's fix 3): a helper that names no attempt speaks of the current
            # one, and a late word of an earlier attempt tells nobody. A word kept with no attempt is the current one's
            told = t and (kv_get(f"start_failed:{tid}"), int(kv_get(f"start_failed:{tid}:attempt") or t["attempt"]))
            if t and t["state"] not in TERMINAL and why and (seen or t["attempt"]) == t["attempt"] and \
                    (why, t["attempt"]) != told:
                kv_set(f"start_failed:{tid}", why)
                kv_set(f"start_failed:{tid}:attempt", t["attempt"])
                # the AI providers build, D24: a model server with no checked model asks for a check, which decides
                if why != NO_CHECKED_MODEL or not lifecycle.model_account(team_read(), agents().get(agent)) or \
                        model_start_refused(agent):
                    emit(t["requester"], "say", f"[hub] The session of {tref(tid)} ({t['title']}) cannot start on "
                         f"{agent}: {why}. Its helper tries again, and the hub tells you if that does not help.",
                         task=tid)
                log("hub", f"{tref(tid)} cannot start on {agent}: {why}")
            return self.json(200, {})
        if kind == "undelivered":
            return self.json(200, {})
        if kind == "conversation_failed":
            # the Codex flip, Chat and files' SHOULD 2: a conversation window of this agent that ended before its
            # session read the message, twice for one message, with what its runner said (a locked runner's refusal),
            # or a start that its helper refused before any window (SHOULD A on the switch). The hub's log keeps it
            # (the board and the manager's resume read it); the message stays unread, and a newer one of its person
            # starts the window again. Never read as a task (parse_task reads C-12 as 12). The line is the agent's,
            # with the helper's words in quotation marks: the hub did not find that cause (Door's NIT on round 2). A
            # quotation mark of those words is escaped, so that none ends the quotation (Chat and files' NIT 2), and so
            # is each character outside ASCII, so that no direction mark or line separator of theirs reaches the log
            # (Door's N2 on the third piece)
            why = text_field(self.form().get("reason"), 300, False)
            c = q1("SELECT id FROM conversations WHERE id=? AND agent=?", (int(task[2:]), agent)) \
                if CONVERSATION_WINDOW.fullmatch(task) else None
            if c and why:
                log(agent, f'its session of the conversation C-{c["id"]} cannot start; its helper says: '
                           f'{json.dumps(why)}')
            return self.json(200, {})
        if kind == "untaken":
            # plan C5: a line told twice that the session did not take, kept for the turn-end check and the
            # manager's flag (C9, C10); the hub types nothing itself. B3: the same time marks a fresh start for it.
            # Under LOCK from the read of the task to its decision: a restart between the check of its start and the
            # mark would give the new attempt a report of the old window, and the records' own decision of a turn end
            # runs under it too, never beside this one.
            with LOCK:
                try:       # a task's window only: parse_task reads C-12, a conversation's window, as T-12
                    t = q1("SELECT * FROM tasks WHERE id=? AND owner=?", (parse_task(task), agent)) \
                        if re.fullmatch(r"T-\d+", task) else None
                except ToolError:
                    t = None
                if t and not start_told(t):
                    # The report of the window of an earlier attempt: a helper sends its report again when the hub did
                    # not answer in time, and a restart can come between. Its mark, newer than the current start, would
                    # hold that start (line_untaken) and count against a session that got no line yet
                    # (tools_never_came).
                    log("hub", f"{agent}'s {task}: an untaken line of an earlier attempt's window; nothing kept")
                    return self.json(200, {})
                t0 = now()
                with area("quiet"):
                    kv_set(f"untaken:{agent}:{task}", t0)
                    if manager_window:
                        kv_set("mgr_untaken_fresh", t0 if fresh else None)
                        kv_set(MGR_UNTAKEN_ERROR, json.dumps(turn_error) if turn_error else None)
                log("hub", f"{agent}'s {task} did not take its line, told twice" +
                    ("; its helper starts a fresh session for it" if manager_window and fresh else "") +
                    (f"; its turns end at the error {turn_error['code']}" if manager_window and turn_error else ""))
                if t and answer_question_of(t["id"]) is not None:       # B5's way up: no line reaches this session
                    if not turn_busy(turn_state(t["id"], t["attempt"]) or {}):
                        answer_again(t, "took none of its lines", t0)
                elif t:     # plan C9: unread messages are no live reason any more, so its last turn end decides again
                    turn_end_check(t, turn_state(t["id"], t["attempt"]), now(), force=True, untaken=True)
            return self.json(200, {})
        if agent == manager_name() and not TASK_CONTEXT.fullmatch(task):    # (an answer window of its is a task's)
            if kind in ("frozen", "moving"):        # plan C2: a fact of the manager's flag (C10)
                kv_set("mgr_screen_frozen", now() if kind == "frozen" else None)
                manager_flag_update(now())
            elif kind is None:
                kv_set("mgr_screen", now())         # the timers turn this into a banner and a notification
            elif kind == "closed":
                # runtime gaps C1: its helper closed its session at a question on its screen, which no person reads,
                # and starts it again on the same conversation: once until that session makes a model call. Its
                # question reached nobody, and the next session hears it here; the owner's flag has nothing to show.
                kv_set("mgr_screen_shown", None)
                kv_set("mgr_screen", None)
                emit(agent, "say", "[hub] Your session showed a question on its own screen, and no person reads that "
                     "screen: your question reached nobody. Its helper closed that session and started it again on "
                     "the same conversation. Decide it yourself, or ask the owner with raise_needs_you.")
                log("hub", "the manager's session started again: it stood at a question on its screen")
                manager_flag_update(now())
            else:       # the watch says when it goes, so the banner stays until then and not for 90 seconds
                # (runtime gaps C1: a usage-limit menu is the limit's own, and its flag says so)
                kv_set("mgr_screen_shown", now() if kind == "shown" else None)
                if kind == "gone":
                    kv_set("mgr_screen", None)
                manager_flag_update(now())
            return self.json(200, {})
        try:
            tid = parse_task(task)
        except ToolError:
            return self.json(200, {})
        t = q1("SELECT * FROM tasks WHERE id=?", (tid,))
        if t and seen is not None and seen != t["attempt"]:
            return self.json(200, {})       # runtime gaps C1: a late word of an earlier attempt's window
        if kind == "closed":
            return self.json(200, {})       # a word about the manager's session only
        if kind == "frozen":
            # plan C2: its runtime may have stopped in the middle of a turn. The requester is told once, and the task
            # waits on its screen until it moves again; nothing is ended
            if t and answer_question_of(tid) is not None:       # B5's way up: no agent may restart it, so the hub does
                if t["owner"] == agent:
                    answer_again(t, "has a frozen screen", now())
            elif t and t["state"] not in TERMINAL and not kv_get(f"screen_frozen:{tid}"):
                kv_set(f"screen_frozen:{tid}", now())
                q("UPDATE tasks SET waiting_on='its screen' WHERE id=?", (tid,))
                emit(t["requester"], "say",
                     f"[hub] {agent}'s session for {tref(tid)} ({t['title']}) is in the middle of a turn, and its screen "
                     f"stopped moving: its runtime may be frozen. Look at that machine, or start the task again with "
                     f"restart_task.", task=tid)
                log("hub", f"{tref(tid)} on {agent}: its running screen stopped moving")
            return self.json(200, {})
        if kind in ("gone", "moving"):
            if kind == "gone":      # runtime gaps C1: no question and no usage-limit menu on its screen now
                kv_set(f"screen_question:{tid}", None)
                kv_set(f"screen_limit:{tid}", None)
            if kind == "moving":
                if not kv_get(f"screen_frozen:{tid}"):
                    return self.json(200, {})
                kv_set(f"screen_frozen:{tid}", None)
                log("hub", f"{tref(tid)} on {agent}: its screen moves again")
            elif kv_get(f"screen_frozen:{tid}"):
                return self.json(200, {})           # it still waits on its frozen screen
            if t and t["state"] not in TERMINAL and t["waiting_on"] == "its screen":
                # what the task waits on again: the question it asked, if one is open, else the owner's secret that
                # it waits on (secret_requests), else nothing on its screen
                asked = q1("SELECT id FROM questions WHERE task=? AND answer IS NULL AND assumed IS NULL ORDER BY id",
                           (tid,))
                secret = None if asked else secret_wait(tid)
                q("UPDATE tasks SET waiting_on=? WHERE id=?",
                  (f"Q-{asked['id']}" if asked else f"N-{secret['id']}" if secret else None, tid))
                if kind == "gone":
                    log("hub", f"{tref(tid)} on {agent}: the question on its screen went")
            return self.json(200, {})
        if kind == "limit":
            # runtime gaps C1: its runtime's usage-limit menu, which the helper never answers. The hold covers it, and
            # its reset starts the task in a new attempt instead of a line that could not be typed (resume_held); a
            # word that comes after the reset starts that attempt now.
            with LOCK:
                if t and t["owner"] == agent and t["state"] not in TERMINAL:
                    kv_set(f"screen_limit:{tid}", t["attempt"])
                    if limit_menu_reset(t) and not fresh_refusal(t, t["attempt"]):
                        new_attempt(t, LIMIT_RESET, limit_reset_text(t))
                        log("hub", f"{tref(tid)} on {agent} starts again: its screen showed the usage-limit menu after "
                                   f"the reset")
            return self.json(200, {})
        carried = q1("SELECT id FROM prompts WHERE task=? AND decision IS NULL AND kind<>'code'", (tid,))
        if carried and PROMPT_POLLS in helper_features(agent):
            # plan C7: this helper tells a question only when no permission hook of the task runs, so this one is
            # Claude Code's own question, shown after its hook ended: the prompt moved to the screen
            q("UPDATE prompts SET decision='screen', decided=?, reason=? WHERE task=? AND decision IS NULL AND "
              "kind<>'code'", (now(), f"its hook ended, and {agent}'s session shows the question on its own screen.",
                               tid))
            log("hub", f"P-{carried['id']} of {tref(tid)} moved to {agent}'s screen")
        elif q1("SELECT id FROM prompts WHERE task=? AND decision IS NULL", (tid,)):
            return self.json(200, {})       # that question is a permission prompt the hub is already carrying
        if not t or t["state"] in TERMINAL:
            return self.json(200, {})
        if kind != "shown" or still is None or t["owner"] != agent or STUCK_SCREENS not in helper_features(agent):
            screen_told(t, agent, " that the hub cannot answer")        # a helper without stuck_screens, as before
            return self.json(200, {})
        with LOCK:
            # runtime gaps C1: kept for running_turns; a session that still moves is decided when it stands still
            kv_set(f"screen_question:{tid}", json.dumps({"attempt": t["attempt"], "at": now(), "still": still}))
            why = screen_attempt(q1("SELECT * FROM tasks WHERE id=?", (tid,)), agent) if still else None
            if why:
                screen_told(t, agent, why)
        self.json(200, {})

    def helper_claude_env(self, agent, window, body):
        """helper_dialog's kind "claude_env": a fault of the machine user's ~/.claude.json at a start of `window`."""
        names, more, refused = body.get("names"), body.get("more", 0), body.get("refused")
        if not CLAUDE_ENV_WINDOW.fullmatch(str(window)) or not isinstance(names, list) or \
                len(names) > CLAUDE_ENV_NAMES or \
                not all(isinstance(n, str) and CLAUDE_ENV_NAME.fullmatch(n) for n in names) or \
                isinstance(more, bool) or not isinstance(more, int) or more < 0 or \
                refused is not None and not isinstance(refused, str) or not (names or refused):
            return self.json(400, {"error": "claude_env names its window, and names (variable names, at most "
                                            f"{CLAUDE_ENV_NAMES}) with how many more, or refused"})
        why = text_field(refused, 200, False) if refused else None
        with area("quiet"):
            kv_set(f"claude_env:{agent}", json.dumps({"window": window, "names": names, "more": more,
                                                      "refused": why, "at": now()}))
        log("hub", f"{agent}'s helper: at the start of {window}, " + (
            f"~/.claude.json refused it: {why}" if why else
            f"the env map of ~/.claude.json names {', '.join(names)}" + (f" and {more} more" if more else "") +
            ": the start's settings give each, never the map's value"))
        return self.json(200, {})

    def helper_key(self, agent):
        """Enrollment (owner API 1.12): the helper of an agent alone on its address registers the SHA-256 of the key
        that it made, once; the same SHA-256 again changes nothing. Address only, so it takes no credential. On a
        shared machine only the owner registers keys. On a server whose own service registers its agents' keys
        (INSTALL_KEY: the install job's key step) only that service and the owner do: any user of that machine can
        call from its address, and its first key would be that user's (the access review of 10 and 11 November
        2026). The answer then says so ("by": "server"), and the helper asks no more. A Founderizer Cloud hub's port
        takes no first key by address alone at all (cloud_key_required, Cloud A1a, as allowed()): each agent there gets
        its first key from its server's install (hub.install_key), also before that server's first reading names
        INSTALL_KEY."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if cloud_mode() and not getattr(self, "cloud_socket", False):
            return self.refuse(agent, "cloud_key_required", f"this is a Founderizer Cloud hub: {agent}'s first key "
                                                            f"comes from its server's own service, at the install, "
                                                            f"and never from an address alone")
        self.works_for(agent)           # no allowed() here: a key of a name that left would wait for its next agent
        want, src = address_of(agent), self.client_address[0]
        if not want or src != want:
            log("hub", f"REFUSED key enrollment for {agent} from {src}")
            return self.json(403, {"error": f"{src} is not {agent}'s machine"})
        if self.bearer() is not None:
            return self.json(400, {"error": "enrollment takes no credential"})
        if not self.helper_generation_ok():
            return
        digest = self.form().get("sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            return self.json(400, {"error": "sha256 must be 64 lowercase hex characters"})
        with LOCK:
            if shared_machine(agent):
                return self.json(409, {"error": "this machine has several agents: the owner registers their keys"})
            known = agent_key(agent)
            if known:
                if hmac.compare_digest(known["sha256"], digest):
                    return self.json(200, {"ok": True, "agent": agent, "since": known["created"]})
                return self.json(409, {"error": f"{agent} already has a different key. Only the owner can replace it."})
            machine = (agents().get(agent) or {}).get("machine")
            if machine and INSTALL_KEY in server_features(machine):
                log("hub", f"REFUSED key enrollment for {agent} from {src}: the server service of {machine} registers "
                           f"its key")
                return self.json(409, {"error": f"the server service of {machine} registers {agent}'s key, at its "
                                                f"install; after that only the owner registers one", "by": "server"})
            t0 = now()
            ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,'enrolled')", (agent, digest, t0))
            # In this hold of the lock, so that the 200 follows the key with no other take of it: a rename that came
            # in between took the key to the new name, and the helper, which keeps its key file only on 200, read 404.
            log(agent, "registered its agent key")
        return self.json(200, {"ok": True, "agent": agent, "since": t0})

    def helper_session(self, agent):
        """A session credential for one task attempt, owner chat or standing session of this agent (owner API 1.12),
        answered once. The hub keeps its SHA-256 with the binding; a newer one for the same binding revokes it."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if os_user_held(agent):         # one OS user for each agent: no session of it starts (the manager is never held)
            return self.refuse(agent, "os_user_shared", f"{shown_role(agent)} {os_user_hold_reason(agent)}, "
                                                        f"so no session of it starts until it runs in a user "
                                                        f"account of its own")
        f = self.form()
        kind, generation = f.get("kind"), f.get("generation")
        with LOCK:                      # the lock of every key change: a key replaced since allowed() issues nothing
            if not agent_key(agent):
                return self.json(409, {"error": f"{agent} has no key; its helper enrolls first"})
            if not key_matches(agent, self.bearer() or ""):
                return self.refuse(agent, "key_mismatch", f"this is not {agent}'s agent key now")
            if not isinstance(generation, str) or generation != kv_get("db_id"):
                return self.json(409, {"error": "hub generation changed"})
            task = attempt = None
            if kind == "task":
                try:
                    task, attempt = parse_task(f.get("task")), int(f.get("attempt"))
                except (ToolError, ValueError, TypeError):
                    return self.json(400, {"error": "a task credential needs task and attempt"})
                t = q1("SELECT * FROM tasks WHERE id=?", (task,))
                if not t or t["owner"] != agent or t["state"] in TERMINAL or t["attempt"] != attempt:
                    return self.json(409, {"error": "that is not a current task attempt of this agent"})
                if space_wake_held(t):
                    return self.json(409, {"error": f"{tref(task)} came from a wake of a newer release of Founderizer, "
                                                    f"and this one does not run it"})
                # B5's way up: an answer task starts only while people's chats are kept apart (else answer_sweep
                # declines its question), and only in the answer form of a helper that still runs it: a helper that
                # lost it (a rollback) would start the holder's whole session. Its question goes where the design
                # puts it at an admit (answer_start_refused): held, up the line, or on with the owner's card
                state = answer_holder_state(agent) if answer_question_of(task) is not None else "ok"
                if answer_question_of(task) is not None and not people_apart():
                    return self.json(409, {"error": f"{tref(task)} answers a person's question, and people's chats "
                                                    f"are not kept apart now, so it does not start"})
                if state != "ok":
                    place = answer_start_refused(task, state)
                    then = "so its card stays with the owner, and its start waits" if place == "card" else \
                        "and nobody above can hold it, so it ended" if place == "no_line" else \
                        "so the question waits until it does" if place == "held" and state == "held" else \
                        "so the question went up" if place else "so it does not start"
                    return self.json(409, {"error": f"{tref(task)} answers a person's question, and this helper does "
                                                    f"not run its answer form now, {then}"})
                # W1 4: each start of a run of a duty with a person checks its gates again; one that fails gives no
                # credential, and the run ends failed with its reason, so no run starts later on stale mail
                held = w1_session_refusal(task)
                if held:
                    w1_run_end(task, held)
                    return self.json(409, {"error": f"{tref(task)} is work for one person that cannot start now, so it "
                                                    f"ended: {held}"})
            elif kind == "chat":
                if role_of(agent) not in ("worker", "lead"):
                    return self.json(409, {"error": "only a worker or a lead has an owner chat"})
            elif kind == "standing":
                if role_of(agent) != "manager":
                    return self.json(409, {"error": "only the fleet manager has a standing session"})
            else:
                return self.json(400, {"error": "kind must be task, chat or standing"})
            token, t0 = secrets.token_urlsafe(32), now()
            # C9: the end of the keep before the credential, in this hold of the lock and in its own try: no stop and no
            # removal leaves a credential without it, and it can stop no start
            first_session(agent, t0)
            with transaction():
                if kind == "chat" and DB.execute("SELECT 1 FROM session_credentials WHERE agent=? AND kind='chat' AND "
                                                 "revoked IS NULL AND ready IS NULL LIMIT 1", (agent,)).fetchone():
                    chat_without_tools()        # the chat that this one replaces never had its tools
                # a task's new credential ends those of its attempt and of every attempt before it (T-12849)
                DB.execute("UPDATE session_credentials SET revoked=? WHERE agent=? AND kind=? AND revoked IS NULL AND "
                           "(? IS NULL OR (task=? AND attempt<=?))", (t0, agent, kind, task, task, attempt))
                DB.execute("INSERT INTO session_credentials(sha256,agent,kind,generation,task,attempt,created) "
                           "VALUES(?,?,?,?,?,?,?)", (hashlib.sha256(token.encode()).hexdigest(), agent, kind,
                                                     generation, task, attempt, t0))
        log(agent, f"session credential for {tref(task) if task else kind}")
        return self.json(200, {"token": token}, {"Cache-Control": "no-store"})

    def helper_integrations(self, agent):
        """The GitHub repositories and tools of a task session that starts now (owner feature integrations), as the
        owner set them in team.json now: {repos, tools, tokens, errors}. tokens: one GitHub App installation token for
        each account and access, limited to the agent's repositories with that access, for one hour. The hub keeps no
        token and never logs one.

        A body {"renew": true} (owner API 1.276): the helper renews the tokens of its live task sessions before their
        hour ends (fleet.Helper.renew_tokens). The hub decides again from the agent's grants of now, with the same
        checks, and an agent that is not active gets no repository. The answer is {repos, tokens, errors, renew}:
        GitHub tokens only, and no access token of an OAuth MCP server, which a session gets at its start only. Its log
        line gives the count of the tokens.

        A body {"task": "T-<id>"} names the task whose session starts (fleet.integration_env). For a run of a duty with
        a person of this agent (W1 4, condition 1; Hub core's NIT N1 of piece 3) the answer is empty: its locked start
        loads no repository and no MCP server but Fleet's, so the hub makes no GitHub token, gives no OAuth access
        token and names nothing of the agent's in a note (fleet.github_text). A helper of before this field names no
        task: it gets the tokens, and its closed start drops them. An answer task of B5's way up gets no repository, and
        of the servers only those of its own start (answer_closed_extra)."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if os_user_held(agent):             # one OS user for each agent: a sibling could hold this key
            return self.refuse(agent, "os_user_shared", f"{shown_role(agent)} {os_user_hold_reason(agent)}, "
                                                        f"so the hub gives it no credential until it runs in a "
                                                        f"user account of its own")
        body = self.form()
        a, renew = agents()[agent], body.get("renew") is True
        if a.get("role") not in ("worker", "lead"):
            return self.json(409, {"error": "only a worker or a lead has task sessions"})
        named = body.get("task")
        run = read_row("SELECT * FROM tasks WHERE id=? AND owner=?",
                       (int(named[2:]), agent)) if isinstance(named, str) and TASK_CONTEXT.fullmatch(named) else None
        if w1_run_task(run):
            log(agent, f"no GitHub token and no MCP access for {tref(run['id'])}: work for one person, locked")
            return self.json(200, {"repos": {}, "tools": [], "tokens": [], "errors": [], "mcp": {},
                                   "mcp_problems": []}, {"Cache-Control": "no-store"})
        if renew and space_wake_agent_open(agent):
            # A 5xx answer changes no file on the machine, and the helper asks again in a minute (Helper.renew_tokens):
            # an answer of 200 with no repository took the tokens of the agent's other sessions from them for an hour.
            return self.json(503, {"error": "a session of a newer release is still open on this machine: ask again"},
                             {"Cache-Control": "no-store"})
        if space_wake_held(run):
            log(agent, f"no GitHub token and no MCP access for {tref(run['id'])}: blocked wake of a newer release")
            return self.json(200, {"repos": {}, "tools": [], "tokens": [], "errors": [], "mcp": {},
                                   "mcp_problems": []}, {"Cache-Control": "no-store"})
        repos, tools, tokens, errors = dict(a.get("repos") or {}), list(a.get("tools") or []), [], []
        if run is not None and answer_question_of(run["id"]) is not None:
            starts = answer_closed_extra(agent, run["id"])["shell_off"]["servers"]
            repos, tools = {}, [name for name in tools if name in starts]
        # A url server whose key is Fleet's own (lifecycle.mcp_fleet_key) goes to no helper: one of an older release
        # loads each name that it gets, with the session's GitHub token as its bearer. Its reason is in mcp_problems.
        known = tool_catalog(TEAM)
        keyed = {name: lifecycle.mcp_fleet_key(known.get(name) or {}) for name in tools}
        tools = [name for name in tools if not keyed[name]]
        # support plan F1: no repository and no GitHub token for a Shell-off session; and none renewed for an agent
        # that the owner made inactive
        if shell_off(agent) or (renew and not agent_active(agent)):
            repos = {}
        if repos:
            door_round_wait(agent, repos)       # a grant of a moment ago: the Mac's round gives it to the door
            try:            # outside the hub's lock: GitHub can take seconds
                tokens, errors = github_tokens(repos, agent)
            except GitHubError as e:
                errors = [{"repos": sorted(repos), "error": str(e)}]
            errors = door_round_errors(agent, errors)       # a grant that the door gets at the Mac's next round
            if renew:
                log(agent, f"GitHub tokens renewed for a task session: {len(tokens)}" +
                    (f", {len(errors)} group(s) refused" if errors else ""))
            else:
                log(agent, "GitHub tokens for a task session: " + ("; ".join(
                    f"{t['access']} {', '.join(t['repos'])}" for t in tokens) or "none") +
                    "".join(f"; refused for {', '.join(e['repos'])}: {e['error']}" for e in errors))
            # plan 13, item 4: a token that the door made shows that its App key works, and the renewal may start (a
            # refused repository is a grant or a reach, not the key)
            if tokens and door_conf() is not None and not kv_get("door_first_token"):
                kv_set("door_first_token", str(round(now())))
                log("hub", f"the first task session's GitHub tokens through the door worked ({agent})")
        if renew:
            return self.json(200, {"repos": repos, "tokens": tokens, "errors": errors, "renew": True},
                             {"Cache-Control": "no-store"})
        # Each oauth MCP server that this agent has gets one access token for this session (owner feature mcp): the
        # hub refreshes it from its own file, and no refresh token and no client secret leaves the hub. The hub logs
        # no token.
        servers, problems = {}, []
        catalog = tool_catalog(TEAM)            # the applied team: an owner change counts from its commit
        # A server whose text a session would replace (lifecycle.mcp_left_out) goes to no helper: one of an older
        # release loads each name that it gets, and prints the reason in mcp_problems
        left = {name: lifecycle.mcp_left_out(catalog.get(name) or {}, a.get("runtime")) for name in tools}
        problems += [f"The MCP server {name} is not loaded: {why}." for name, why in left.items() if why]
        tools = [name for name in tools if not left[name]]
        for name in list(tools):
            if (catalog.get(name) or {}).get("auth") != "oauth":
                continue
            kept = mcp_hold_kept(agent, name)
            if kept:
                problems.append(f"The MCP server {name} is not loaded: {kept}.")
                tools.remove(name)
                continue
            try:
                access, ends = mcp_access(name)
            except Refusal as e:            # Fleet's own words, or fixed words: a server's text reaches no session
                why = str(e) if str(e) in (MCP_UNCONNECTED, MCP_ENDED, mcp.TOKEN_FORM_SAYS) else \
                    "the server did not give an access now; the owner can sign in again in Settings, Apps"
                problems.append(f"The MCP server {name} is not loaded: {why}.")
                continue
            seen = token_kind(access)
            if seen:            # kept in memory, so kept_app reads it for a connection whose Connect wrote no kind
                MCP.setdefault("kinds", {})[name] = seen
            if seen and not owner_gave(agent, name):
                # the token's own form names GitHub or Stripe (ACCESS_TOKEN_KINDS), also for a connection from before
                # token_kind was kept, or one whose Connect wrote none (the Door area's read, M1')
                problems.append(f"The MCP server {name} is not loaded: its access is the owner's own account, and the "
                                f"owner did not give it to this agent.")
                tools.remove(name)
                continue
            why = lifecycle.mcp_left_out(catalog[name], a.get("runtime"), access)
            if why:         # an access token that the hub saved before mcp._tokens refused a $ in one
                problems.append(f"The MCP server {name} is not loaded: {why}.")
                tools.remove(name)
                continue
            servers[mcp_variable(name)] = access
            log(agent, f"an access token of the MCP server {name} for a task session, for "
                       f"{max(0, int(ends - now()) // 60)} minutes")
        problems = [f"The MCP server {name} is not loaded: {lifecycle.mcp_fleet_key_says(key)}."
                    for name, key in keyed.items() if key] + problems
        answer = {"repos": repos, "tools": tools, "tokens": tokens, "errors": errors, "mcp": servers,
                  "mcp_problems": problems}
        # Local Work Bridge (DESIGN.md v3.1, section 3.2): the branches handed to this task, of the repositories that
        # this start gives, and none when there is none (a helper of before reads no such key)
        refs = task_in_refs(run["id"], agent, repos) if run is not None else {}
        if refs:
            answer["refs"] = refs
        return self.json(200, answer, {"Cache-Control": "no-store"})

    def helper_repo_upstream(self, agent):
        """POST /helper/repo-upstream/<agent> (Local Work Bridge, DESIGN.md v3.1, section 3.4): the helper saw that
        the upstream branch of a repository of a live task session moved past the session's HEAD. Body {task: T-<id>,
        repo, branch, upstream_sha}. The hub keeps one unread quiet say for each task and repository, which says only
        the repository, the branch and the commit's first 7 characters (no subject and no author: text of the
        repository reaches no [hub] line), and the session reads it with its next fleet call. The same upstream_sha
        again changes nothing ({"ok": true, "deduped": true}). Only for a task that this agent runs now, of a
        repository that it holds and that the task's person list leaves it; unfile_notices marks the line read when
        the task ends."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):         # its agent key, and the database generation (helper_generation_ok)
            return
        f = self.form()
        named, repo, branch, sha = f.get("task"), f.get("repo"), f.get("branch"), f.get("upstream_sha")
        repo = repo.lower() if isinstance(repo, str) else None
        if not isinstance(named, str) or not TASK_CONTEXT.fullmatch(named):
            return self.json(400, {"error": "task must be T-<id>"})
        if repo is None or not REPO_REF_NAME.fullmatch(repo) or not repo_ref_branch_ok(branch) or \
                not isinstance(sha, str) or not REPO_REF_SHA.fullmatch(sha):
            return self.json(400, {"error": "repo is owner/name, branch a branch name as git takes it, and "
                                            "upstream_sha 40 lowercase hex characters"})
        tid = int(named[2:])
        text = (f"[hub] Upstream moved on {repo} ({branch} -> {sha[:7]}). Run git fetch / git pull --rebase before "
                f"continuing or pushing.")
        extra = json.dumps({"quiet": True, "repo_upstream": repo, "upstream_sha": sha})
        with LOCK, transaction():
            t = read_row("SELECT * FROM tasks WHERE id=?", (tid,))
            if t is None or t["owner"] != agent:
                why = "not_your_task"
            elif t["state"] in TERMINAL or os_user_held(agent) or shell_off(agent) or is_reviewer(agent) or \
                    answer_question_of(tid) is not None or w1_run_task(t):
                why = "closed"
            else:
                held = {str(r).lower() for r in (agents()[agent].get("repos") or {})}
                scope = task_scope(t)
                if scope is not None:
                    held &= {str(r).lower() for r in scope_effective(agent, scope["grants"])["repos"]}
                why = None if repo in held else "not_held"
            if why is None:
                seen = DB.execute("SELECT 1 FROM events WHERE task=? AND kind='say' AND "
                                  "json_extract(NULLIF(extra,''), '$.repo_upstream')=? AND "
                                  "json_extract(NULLIF(extra,''), '$.upstream_sha')=? LIMIT 1",
                                  (tid, repo, sha)).fetchone()
                why = "deduped" if seen else None
            if why is None:
                unread = DB.execute("SELECT id FROM events WHERE task=? AND agent=? AND kind='say' AND read_at IS NULL "
                                    "AND json_extract(NULLIF(extra,''), '$.repo_upstream')=? ORDER BY id DESC LIMIT 1",
                                    (tid, agent, repo)).fetchone()
                if unread:
                    DB.execute("UPDATE events SET text=?, created=?, extra=? WHERE id=?",
                               (text, now(), extra, unread["id"]))
                else:
                    filed, about = filed_about(agent, "say", tid)
                    DB.execute(*event_row(agent, "say", filed, text, now(), extra, about))
        if why == "not_your_task":
            return self.json(403, {"error": f"{named} is not a task that {agent} runs"})
        if why == "closed":
            return self.json(409, {"error": f"{named} takes no note of its upstream now"})
        if why == "not_held":
            return self.json(403, {"error": f"{agent} works on no {repo} in {named}"})
        if why == "deduped":
            return self.json(200, {"ok": True, "deduped": True})
        log(agent, f"upstream of {repo} {branch} moved to {sha[:7]} for {named}")
        return self.json(200, {"ok": True})

    def helper_mint(self, agent):
        """Support plan F3: the request job for the token of one mint server (lifecycle.mcp_server, auth "mint") of a
        task session that starts now. The agent's vault sends it (fleet.mint_tokens) as a call_api request is sent:
        POST <mint> at the site of the server's key, with {<mint_field>: the case key of the task} or an empty body,
        and the key never leaves the vault. {"job": null} for a task that works no case, when the server names its
        case, and for a run of work for one person (W1 4), whose closed start names no server: its session starts
        without that server. A session of a Shell-off agent gets a token only for a server that the duty of its task
        names, so a ticket's session never gets the token of a review. The helper reports the job's status and never
        its body, so neither the hub nor any session but that one sees the token."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if os_user_held(agent):         # one OS user for each agent: no session of it starts (the manager is never held)
            return self.refuse(agent, "os_user_shared", f"{shown_role(agent)} {os_user_hold_reason(agent)}, "
                                                        f"so no session of it starts until it runs in a user "
                                                        f"account of its own")
        f, a = self.form(), agents()[agent]
        tool, attempt = f.get("tool"), f.get("attempt")
        # a session's catalog: a server of the fleet manager's whose address is not at its key's site now gets no
        # token, also for a helper that asks with a catalog of its own (lifecycle.mcp_manager_refusal)
        entry = tool_catalog(TEAM, session=True).get(tool) if isinstance(tool, str) else None
        mine = ((TEAM.get("mcp") or {}).get(tool) or {}).get("by") == lifecycle.MCP_MARK if isinstance(tool, str) \
            else False
        if not entry and mine and tool in (a.get("tools") or []):        # its helper leaves only it out (mint_tokens)
            return self.json(409, {"error": f"the MCP server {tool} {lifecycle.MINT_OFF_SITE} now"})
        if not entry or not entry.get("mint") or tool not in (a.get("tools") or []):
            return self.json(409, {"error": f"{tool} is no mint server of {agent}"})
        try:
            tid = parse_task(f.get("task"))
        except ToolError:
            return self.json(400, {"error": "task is a task id"})
        ref = mint_login(agent, entry["mint"]["key"])
        if not ref:
            return self.json(409, {"error": f"{agent} holds no key {entry['mint']['key']} for {tool}"})
        missing = create_missing(agent, kind="request")
        if missing:
            return self.json(409, {"error": f"Secrets can't send it from this computer right now ({', '.join(missing)})."})
        with LOCK:
            t = q1("SELECT * FROM tasks WHERE id=? AND owner=?", (tid, agent))
            if not t or t["state"] in TERMINAL or str(t["attempt"]) != str(attempt):
                return self.json(409, {"error": "no such open task attempt of this agent"})
            if w1_run_task(t):
                # W1 4: no token for a session that a stranger's mail steers, also for a helper that does not read
                # its closed start, as helper_integrations gives a run none
                log(agent, f"no token of the MCP server {tool} for {tref(tid)}: work for one person, locked")
                return self.json(200, {"job": None})
            asked = question_record(tid) if shell_off(agent) and not t["responsibility"] else None
            if asked and tool in question_servers(agent):
                # a colleague's question about one record (ask_team's record): a token for that record, named by the
                # person and the message of theirs that asks, which the service counts and limits, and whose tools
                # the service decides
                c, person = None, staff_question(tid)[1]
                body = {entry["mint"]["field"]: asked["record"], "asked_by": f"P-{person['id']}/CM-{asked['message']}"}
            else:
                if shell_off(agent):
                    duty = read_row("SELECT servers FROM responsibilities WHERE id=?", (t["responsibility"],)) \
                        if t["responsibility"] else None
                    if tool not in ((duty_tools(duty["servers"]) if duty else None) or []):
                        log(agent, f"REFUSED a token request of {tool} for {tref(tid)}: its duty names no such server")
                        return self.json(409, {"error": f"the duty of {tref(tid)} names no MCP server {tool}"})
                c = case_row(t["duty_case"]) if t["duty_case"] else None
                field = entry["mint"]["field"]
                if field and not c:
                    return self.json(200, {"job": None})
                body = {field: c["key"]} if field else {}
                covering = report_covering(tid) if field else None
                if covering:        # support plan F4: a covered ticket's session, whose own event has already ended
                    body["covered_by"] = covering
                asking = report_asking(tid) if field and not covering else None
                if asking:          # and a session that answers a question about a report of that ticket
                    body["asked_by"] = asking
                noticing = report_noticing(tid) if field and not covering and not asking else None
                if noticing:        # and a session that tells a ticket where an open case stands (tell_tickets)
                    body["notice_of"] = noticing
                reminding = case_reminding(tid) if field and not covering and not asking and not noticing else None
                if reminding:       # and a session that a time of the case started (case_reminder)
                    body["reminder"] = reminding
            jid = ins("INSERT INTO jobs(agent,task,kind,login,target,created,request_id,attempt,method,path,body,auth,"
                      "headers,timeout) VALUES(?,?,'request',?,?,?,?,?,'POST',?,?,'bearer','{}',NULL)",
                      (agent, tid, ref, f"mint:{tool}", now(), str(uuid.uuid4()), t["attempt"], entry["mint"]["path"],
                       json.dumps(body)))
        log(agent, f"a token request of the MCP server {tool} for {tref(tid)}" + (f" ({cref(c)})" if c else "") +
            f": job {jid}")
        return self.json(200, {"job": jid})

    def helper_mcp_program(self, agent):
        """POST /helper/mcp/program/<agent>: this machine's answer to one program check of POST /ui/mcp/check
        (owner feature mcp_program). The helper resolved the name as a task session does and ran nothing. `taken`
        is false when the hub does not wait for this answer any more, which is no error of the helper's. error: why
        the install of a package failed on that machine, which the hub keeps as one line of at most MCP_PROBE_WHY
        characters, with no character of Unicode category C and each registered login masked; a helper from before
        it sends none."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        f = self.form()
        found, path, error = f.get("found"), f.get("path"), f.get("error")
        if not isinstance(found, bool):
            return self.json(400, {"error": "found must be true or false"})
        if path is not None and not (isinstance(path, str) and 0 < len(path) <= 500):
            return self.json(400, {"error": "path must be the resolved program, or null"})
        if error is not None and not isinstance(error, str):
            return self.json(400, {"error": "error must be the reason why an install failed, or null"})
        why = None
        if error and not found:         # a long text costs no more than four times what is kept of it
            raw = cut_whole(error, 4 * MCP_PROBE_WHY)
            # Each character of Unicode category C (control, format, surrogate, private use, unassigned) goes, but
            # tab and the line ends, and not as a space. The mask finds a login only whole, so it reads the text as it
            # came (a login whose own value holds such a character) and again without them (a login that one stood
            # inside of, which the search of a login keeps, such as a private-use one).
            kept = "".join(c for c in mask_secrets(raw) if c in "\t\n\r" or unicodedata.category(c)[0] != "C")
            why = cut_whole(mask_secrets(" ".join(kept.split())), MCP_PROBE_WHY).rstrip()
        return self.json(200, {"taken": mcp_probe_answer(agent, f.get("probe"), found, path if found else None,
                                                         why or None)})

    def helper_takeover(self, agent):
        """POST /helper/takeover/<agent> (helper feature takeover_screen, build plan 04 S6): its answer to one
        takeover_open: {nonce, port, password}, the agent's screen-sharing port and the new one-time password of the
        sharing of its screen, or {nonce, refused} with its reason (no_browser, provider, screen). The password goes
        to the press that waits for it, in memory, and to no row and no log line. `taken` is false when no press
        waits for this answer any more."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        f = self.form()
        nonce, refused = f.get("nonce"), f.get("refused")
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 64:
            return self.json(400, {"error": "nonce must be the nonce of the takeover_open event"})
        if refused is not None:
            if refused not in TAKEOVER_REASONS or set(f) - {"nonce", "refused"}:
                return self.json(400, {"error": "refused must be no_browser, provider or screen, alone"})
            answer = {"refused": refused}
        else:
            port, password = f.get("port"), f.get("password")
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 or \
                    not isinstance(password, str) or not TAKEOVER_PASSWORD.fullmatch(password) or \
                    set(f) - {"nonce", "port", "password"}:
                return self.json(400, {"error": "send port and password (8 letters and digits), or refused"})
            answer = {"port": port, "password": password}
        return self.json(200, {"taken": takeover_answer(agent, nonce, answer)})

    def helper_pages(self, agent):
        """POST /helper/pages/<agent>: the files of pages/<name>/ sent by an agent's helper after write_page emitted
        event 'page_files' (stage 1, piece 1 step B). Validates token against PAGES_PENDING, path/duplicate/base64/size
        rules, required index.html, optional page.json lists, whole-version secret scan outside LOCK under
        page_check_lock (H17), and disk/agent/fleet byte budgets."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if os_user_held(agent):
            return self.refuse(agent, "os_user_shared", f"{shown_role(agent)} {os_user_hold_reason(agent)}, "
                                                        f"so the hub gives it no credential until it runs in a "
                                                        f"user account of its own")
        if not pages_open():
            return self.json(409, {"error": PAGES_CLOSED_WORDS})
        f = self.form()
        name, token, sent, helper_err = f.get("page"), f.get("token"), f.get("files"), f.get("error")
        if not (isinstance(name, str) and PAGE_NAME.fullmatch(name) and isinstance(token, str) and token):
            return self.json(400, {"error": "invalid page or token"})
        with PAGES_LOCK:
            pending = PAGES_PENDING.get(token)
            if (not pending or pending["agent"] != agent or pending["page"] != name or
                    pending["done"] or pending["answer"] is not None or pending["checking"]):
                return self.json(200, {"taken": False})
            pending["checking"] = True

        def fail(status, msg):
            msg = page_said(msg)        # a path that it names holds no registered secret
            with PAGES_LOCK:
                if not pending["done"] and pending["answer"] is None:
                    pending["answer"] = {"error": msg}
                    pending["event"].set()
            return self.json(status, {"error": msg})

        try:
            if isinstance(helper_err, str) and helper_err:
                said = page_said(helper_err[:2000])[:1200]      # its search before the lock, as in fail
                with PAGES_LOCK:
                    if not pending["done"] and pending["answer"] is None:
                        pending["answer"] = {"error": said}
                        pending["event"].set()
                return self.json(200, {"taken": True})
            if not isinstance(sent, list) or not (1 <= len(sent) <= PAGE_FILES):
                return fail(400, f"files must be a list of 1 to {PAGE_FILES} files")
            files, seen_lower, total = {}, set(), 0
            for one in sent:
                if not isinstance(one, dict):
                    return fail(400, "each file entry must be an object with path and data")
                path, raw_b64 = one.get("path"), one.get("data")
                if not page_path_valid(path):
                    return fail(400, page_said_of(path, f"invalid file path {str(path)[:4000]!r}"[:140]))
                if page_path_reserved(path):
                    return fail(400, f"file path {path!r} is reserved for the hub's kit")
                folded = path.lower()
                if folded in seen_lower:
                    return fail(400, f"two files differ only in letter case ({path})")
                seen_lower.add(folded)
                if not isinstance(raw_b64, str):
                    return fail(400, f"{path}: data must be base64 text")
                try:
                    data = base64.b64decode(raw_b64, validate=True)
                except ValueError:
                    return fail(400, f"{path}: invalid base64 data")
                if len(data) > PAGE_FILE_MAX:
                    return fail(413, f"{path}: exceeds {PAGE_FILE_MAX // MIB} MiB limit")
                total += len(data)
                if total > PAGE_TOTAL_MAX:
                    return fail(413, f"version exceeds {PAGE_TOTAL_MAX // MIB} MiB total limit")
                files[path] = data
            if "index.html" not in files:
                return fail(400, "index.html is required")
            lists, json_title = None, None      # no page.json, or none with "lists": the artifact keeps its lists
            try:
                if "page.json" in files:
                    lists, json_title = page_parse_config(files["page.json"])
                page_secret_check(files, agent, stop=lambda: pending["done"],
                                  queued=lambda waits: pending.update(queued=waits))
            except Refusal as e:
                return fail(e.status, str(e))
            except Exception as e:  # noqa: BLE001 -- the session gets an answer, and not its timeout
                print(f"hub: the check of an artifact's version failed ({type(e).__name__})", flush=True)
                return fail(422, "the hub could not check this version, so nothing was kept")
            with LOCK:
                try:
                    page_budget_check(agent, page_version_adds(read_row(
                        "SELECT id FROM pages WHERE keeper=? AND name=?", (agent, name)), total), pending["person"])
                except Refusal as e:
                    return fail(e.status, str(e))
            with PAGES_LOCK:
                if pending["done"]:
                    return self.json(200, {"taken": False})
                pending["answer"] = {"files": files, "lists": lists, "title": json_title, "total_bytes": total}
                pending["event"].set()
            return self.json(200, {"taken": True})
        finally:
            with PAGES_LOCK:
                pending["checking"] = False

    def helper_outputs(self, agent):
        """POST /helper/outputs/<agent>: the files of one task's outputs folder, which this agent's helper sends when
        a delivery, or a send before it (report_progress outputs), asks for them (helper feature task_outputs,
        deliver_outputs). A file is {path, data} in base64, or since R15 {path, sha256} of a blob whose bytes this
        helper sent first (PUT /helper/blobs; a 409 with `missing` names one that it did not send to this process).
        Every file is checked here, and the send that waits keeps them. A file that holds a registered secret is left
        out and named; so is each file the helper itself did not send. `taken` is false when no send waits for these
        files any more: one that a later send of the folder took the place of, too. A stage of the folder before
        deliver_result (`stage`: true, R17) comes in two steps: `begin` gives it its epoch, before its helper reads the
        folder (outputs_stage_begin), and its list names that epoch (outputs_stage)."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if os_user_held(agent):             # one OS user for each agent: a sibling could hold this key
            return self.refuse(agent, "os_user_shared", f"{shown_role(agent)} {os_user_hold_reason(agent)}, "
                                                        f"so the hub gives it no credential until it runs in a "
                                                        f"user account of its own")
        f = self.form()
        token, ref, sent, unsent = f.get("outputs"), f.get("task"), f.get("files"), f.get("skipped") or []
        stage = f.get("stage") is True and not token
        # the attempt of the session whose hook staged the folder (outputs_stage), which its helper checked
        attempt = f.get("attempt") if isinstance(f.get("attempt"), int) and not isinstance(f.get("attempt"), bool) \
            else None
        folder = f.get("folder") if isinstance(f.get("folder"), bool) else None
        copies = f.get("left") if isinstance(f.get("left"), list) else []
        if not isinstance(ref, str) or not re.fullmatch(r"T-[1-9][0-9]{0,17}", ref):
            return self.json(400, {"error": "task must be T-<id>"})
        if stage and f.get("begin") is True:    # a stage's first step: its epoch, before its folder is read
            return self.json(200, outputs_stage_begin(agent, ref, attempt))
        # Local Work Bridge (section 3.5): the branches that the task's commits are on. An entry that fails its checks
        # is dropped and logged, and never refuses the files (a helper of before sends no "repos")
        repos, dropped = repo_out_entries(f.get("repos"), agent)
        if dropped:
            log(agent, f"{dropped} entr{'y' if dropped == 1 else 'ies'} of the repositories of {ref}'s files left out: "
                       f"not a branch of a repository of {agent}'s, as section 3.1 takes it")
        if not isinstance(sent, list) or len(sent) > OUTPUTS_FILES or not isinstance(unsent, list):
            return self.json(400, {"error": f"files must be a list of at most {OUTPUTS_FILES}, skipped a list"})
        if stage:
            # its epoch is the one that its first step gave (outputs_stage_begin): a stage with none, or with one that
            # moved on since, is not taken and not checked, so that its delivery asks the helper for the folder
            epoch = f.get("epoch") if isinstance(f.get("epoch"), int) and not isinstance(f.get("epoch"), bool) else None
            t_open = q1("SELECT id, owner, state, attempt FROM tasks WHERE id=?", (int(ref[2:]),))
            if not t_open or t_open["owner"] != agent or t_open["state"] in TERMINAL or \
                    attempt is not None and attempt != t_open["attempt"] or epoch is None:
                return self.json(200, {"taken": False})
            with OUTPUTS_LOCK:
                if OUTPUTS_STAGE_EPOCH.get((agent, t_open["id"])) != epoch:
                    return self.json(200, {"taken": False})
            check_key = ("stage", agent, ref, epoch)
        else:
            epoch = None
            if not outputs_waiting(token, agent):
                return self.json(200, {"taken": False})
            check_key = token
        # A helper sends the files again after its own 120 s while the first send of them is still checked (a long
        # search for logins: one run of 24 MiB is more than an hour), and again: each send held the whole delivery
        # meanwhile (24 MiB, more than 100 MiB decoded and searched), until a small hub's memory ended. A send that
        # comes while the first one is checked keeps none of its body and answers what the first one answered; after a
        # first one with no 200 answer it gives none, so that its helper sends the files again, to a check of their own.
        # A stage is never such a send: its epoch makes it a check of its own, and a newer folder never takes the
        # answer of an older one (the second read of R17, round 3).
        with OUTPUTS_LOCK:
            first = OUTPUTS_CHECKS.get(check_key)
            if first is None:
                OUTPUTS_CHECKS[check_key] = mine = [threading.Event(), None]
        if first is not None:
            self._raw = f = sent = unsent = None
            first[0].wait()
            if first[1] is None:
                self.close_connection = True
                return None
            return self.json(200, {"taken": first[1]})
        try:
            return self.outputs_checked(agent, token, ref, sent, unsent, mine, folder=folder, copies=copies, stage=stage,
                                        attempt=attempt, epoch=epoch, repos=repos)
        finally:
            with OUTPUTS_LOCK:
                OUTPUTS_CHECKS.pop(check_key, None)
            mine[0].set()

    def outputs_checked(self, agent, token, ref, sent, unsent, mine, folder=None, copies=(), stage=False, attempt=None,
                        epoch=None, repos=()):
        """helper_outputs of the one send of a delivery's files that checks them: every file's checks, the search for
        logins, and the answer to the delivery that waits. mine[1]: its `taken`, for the sends that wait for it.

        Every file's checks come first, and a delivery that they refuse is not searched. Then the files are searched
        for logins one window of their bytes at a time (LoginSearch): a file that a helper of R15 sent first (PUT
        /helper/blobs) is read from the store a piece at a time, and the send keeps only its SHA-256 and its size,
        for commit_outputs. So the hub holds no file of the delivery whole, where it held all of them and their texts
        at once (24 MiB and more: the R15 validator's finding 3), but one that may pack text (PackedEnds): its readers
        unpack it whole (packed_refusal, R14), one file of all the deliveries at a time. The bytes of an older helper's
        send come in its list, in base64, and are searched in the same way."""
        allow, files, skipped, seen, total = outputs_allow(ref), {}, [], set(), 0
        # `pending` keeps the delivery's order: a skip (a dict), or a file that passed its checks: (its path, its
        # blob's SHA-256 or None, its size, its bytes from an older helper or None, its facts: BytesFacts.done)
        pending = []
        for one in sent:
            path = one.get("path") if isinstance(one, dict) else None
            if isinstance(path, str) and len(path) <= 400 and OUTPUTS_AGENTS_MD.search(path) and \
                    allow.match(OUTPUTS_AGENTS_MD.sub("x", path)):      # the AI providers build: no AGENTS.md
                pending.append({"path": path, "why": OUTPUTS_BAD_NAME})
                continue
            if not isinstance(path, str) or len(path) > 400 or not allow.match(path):
                return self.json(400, {"error": f"{str(path)[:200]} is not a file of outputs/{ref}/"})
            if OUTPUTS_CACHE in path.split("/")[2:-1]:
                continue                    # Python's cache, from a helper of a release before it left it out
            if path.lower() in seen:        # two names that differ only in case are one file on a Mac
                pending.append({"path": path, "why": "another file has this name in other letter case"})
                continue
            seen.add(path.lower())
            data = None
            if "sha256" in one:             # R15: a helper that sent the file's bytes first (PUT /helper/blobs)
                sha = one.get("sha256")
                if not (isinstance(sha, str) and BLOB_SHA.fullmatch(sha)):
                    return self.json(400, {"error": f"{path}: sha256 must be 64 characters 0-9 and a-f"})
                facts = blob_held(agent, sha)
                if facts is None:           # its bytes did not come from this agent's helper to this process lately
                    return self.json(409, {"error": f"{path}: send its bytes first, to /helper/blobs/{agent}/{sha}",
                                           "missing": sha})
                size = blob_size(sha)
                if size is None:            # a disk fault: no drop and no sweep takes a blob that blob_held gives
                    return self.json(409, {"error": f"{path}: send its bytes again, to /helper/blobs/{agent}/{sha}",
                                           "missing": sha})
            else:
                try:
                    data = base64.b64decode(one.get("data") if isinstance(one.get("data"), str) else "",
                                            validate=True)
                except ValueError:
                    return self.json(400, {"error": f"{path}: data must be base64"})
                sha, size, facts = None, len(data), None
            total += size
            if size > OUTPUTS_FILE_MAX or total > OUTPUTS_TOTAL_MAX:
                return self.json(413, {"error": f"a file is at most {OUTPUTS_FILE_MAX // MIB} MiB and one delivery "
                                                f"{OUTPUTS_TOTAL_MAX // MIB} MiB"})
            pending.append((path, sha, size, data, facts))

        def lost(e, path, sha):
            if e.status == 404:
                return self.json(409, {"error": f"{path}: send its bytes again, to /helper/blobs/{agent}/{sha}",
                                       "missing": sha})
            return self.json(e.status, refusal_body(e))
        if stage:
            with OUTPUTS_LOCK:          # its epoch moved while its body came or was read: stale, and never searched
                if OUTPUTS_STAGE_EPOCH.get((agent, int(ref[2:]))) != epoch:
                    mine[1] = False
                    return self.json(200, {"taken": False})
        search, ends = LoginSearch(), {}
        for n, one in enumerate(pending):
            if isinstance(one, dict):
                continue
            path, sha, size, data, facts = one
            try:
                if sha is None:
                    view = memoryview(data)
                    search.file(n, (view[at:at + BLOB_PIECE] for at in range(0, len(view), BLOB_PIECE)),
                                BytesFacts().update(data).done())
                else:
                    ends[n] = PackedEnds()
                    search.file(n, ends[n].watch(blob_pieces(sha)), facts)
            except BlobFault as e:
                return lost(e, path, sha)
        search.flush()
        # what the delivery's packed files unpack and cost the search, all of them together (R14, packed_refusal): a
        # stored file is read whole for it only when its ends say that it may pack text (PackedEnds)
        delivery = {"unpack": [OUTPUTS_UNPACK], "reads": 0, "hashes": 0}
        for n, one in enumerate(pending):
            if isinstance(one, dict):
                skipped.append(one)
                continue
            path, sha, size, data, _ = one
            if n in search.hits:
                skipped.append({"path": path, "why": "it holds a registered secret"})
                continue
            try:
                if (sha is None or ends[n].packs()) and \
                        packed_refusal(data if sha is None else functools.partial(blob_bytes, sha), delivery):
                    skipped.append({"path": path, "why": "it holds a registered secret"})
                    continue
            except BlobFault as e:
                return lost(e, path, sha)
            files[path] = data if sha is None else {"sha256": sha, "size": size}
        for one in unsent[:50]:             # what the helper did not send, and why: said in the result as it is
            one = one if isinstance(one, dict) else {}
            path = LINE_CONTROL.sub("", " ".join(str(one.get("path") or "").split()))
            path = cut_whole(path, 200) or path and "…"     # before secret_hit reads it: the result keeps it
            why = LINE_CONTROL.sub("", " ".join(str(one.get("why") or "").split()))[:120]
            if path and why:
                skipped.append({"path": "a file whose name holds a registered secret" if secret_hit(path) else path,
                                "why": "a registered secret" if secret_hit(why) else why})
        kept = []
        for path in copies[:20]:            # an older helper's copies that a move could not put back, as they are
            path = LINE_CONTROL.sub("", " ".join(path.split()))[:200] if isinstance(path, str) else ""
            if path and not secret_hit(path):
                kept.append(path)
        if stage:
            taken = mine[1] = outputs_stage(agent, ref, files, skipped, folder, kept, attempt=attempt, epoch=epoch,
                                              repos=repos)
            return self.json(200, {"taken": taken})
        taken = mine[1] = outputs_answer(agent, token, ref, files, skipped, folder, kept, repos=repos)
        if taken:
            late_outputs(token)         # plan C7: files that came after the delivery stopped waiting
        return self.json(200, {"taken": taken})

    def helper_vault_fingerprints(self, agent):
        """A broker registers salted fingerprints of a login that it opened for a confirmed, still open job, before
        it uses the login. No secret value, salt or label comes in: the hub derives the label and salt from the job."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent, broker=True):
            return
        if len(self.body()) > 4096:
            return self.json(400, {"error": "a fingerprint request is at most 4 KiB"})
        f = self.form()
        items = f.get("fingerprints") if isinstance(f, dict) else None
        if isinstance(f, dict) and "deposit" in f:     # owner feature central_vault: a comparison, not a registration
            return self.helper_deposit_check(agent, f)
        if isinstance(f, dict) and "login" in f:       # a value that the vault gives a session (owner feature secrets)
            if set(f) != {"login", "fingerprints"} or not isinstance(f["login"], str) or \
                    not BWS_REF.fullmatch(f["login"]) or not fingerprint_items(items):
                return self.json(400, {"error": "send {login, fingerprints}: one to three items, at most one password, "
                                                "each {kind, hash (64 lowercase hex), len (8 or more)}"})
            ref = f["login"].lower()
            with LOCK:
                if agents()[agent].get("vault") == "none" or ref not in dict(read_secrets(agent)):
                    return self.json(409, {"error": f"{agent} may not read this secret"})
                t0 = now()                          # inside LOCK: the bound's hour and its record agree
                refused = helper_prints_refusal(agent, ref, items, t0)
                if refused:
                    return self.json(refused[0], {"error": refused[1]})
                stored, known = register_fingerprints(ref, items)
                helper_prints_taken(agent, stored, t0)
            log(agent, f"vault registered {stored} new fingerprint(s) for {ref} (read)")
            return self.json(200, {"ok": True, "login": ref, "stored": stored, "known": known})
        valid = (isinstance(f, dict) and set(f) == {"job", "fingerprints"} and isinstance(f["job"], int)
                 and not isinstance(f["job"], bool) and fingerprint_items(items))
        if not valid:
            return self.json(400, {"error": "send {job, fingerprints}: one to three items, at most one password, "
                                            "each {kind, hash (64 lowercase hex), len (8 or more)}"})
        job = f["job"]
        with LOCK:
            row = q1("SELECT * FROM jobs WHERE id=? AND agent=?", (job, agent))
            if row and row["kind"] in SAVE_KINDS:   # the made login of a confirmed job. Nothing stops its first
                if not row["login"]:                # protection: not an ended task, not a removed access, and not
                    return self.json(409, {"error": "this job has no made login"})     # the bound of new rows
                t0 = now()
                refused = helper_prints_refusal(agent, row["login"], items, t0, first_free=True)
                if refused:
                    return self.json(refused[0], {"error": refused[1]})
                stored, known = register_fingerprints(row["login"], items)
                helper_prints_taken(agent, stored, t0)
                log(agent, f"vault registered {stored} new fingerprint(s) for {row['login']} ({row['kind']} job {job})")
                return self.json(200, {"ok": True, "job": job, "stored": stored, "known": known})
            if row and agents()[agent].get("vault") != "broker":
                return self.json(409, {"error": "this agent has no broker access"})
            if not row or row["kind"] not in ("signin", "handover", "request"):
                return self.json(404, {"error": "no such sign-in, handover or request job for this agent"})
            if not row["released"]:
                return self.json(409, {"error": "this job is not confirmed yet"})
            if row["finished"]:
                return self.json(409, {"error": "this job has ended"})
            t = q1("SELECT * FROM tasks WHERE id=?", (row["task"],))        # the grant again, as at confirmation
            if not t or t["owner"] != agent or t["state"] in TERMINAL:
                return self.json(409, {"error": "the task of this job has ended"})
            if active_hold(t["id"]):
                return self.json(409, {"error": "the task of this job is paused or stopped"})
            refused = login_refusal(agent, t, row["login"] or "", "signin" if row["kind"] == "request" else row["kind"],
                                    row["target"] or "", confirm=True)
            if refused:
                return self.json(409, {"error": refused})
            t0 = now()
            refused = helper_prints_refusal(agent, row["login"], items, t0)
            if refused:
                return self.json(refused[0], {"error": refused[1]})
            stored, known = register_fingerprints(row["login"], items)
            helper_prints_taken(agent, stored, t0)
        log(agent, f"vault broker registered {stored} new fingerprint(s) for {row['login']} (job {job})")
        return self.json(200, {"ok": True, "job": job, "stored": stored, "known": known})

    def helper_deposit_check(self, agent, f):
        """Before it saves a delivered value, the vault sends its salted fingerprints, and the hub compares them with
        the ones that the owner's vault registered under that reference: each must be one of them, and the password's
        must be there when the hub has one. So a copy that holds another value than the one the owner saved under that
        name is never kept, whoever sealed it. After the owner replaced the value of the reference, the ones are those
        of the value that the central vault holds now (secret_values), so a copy of the value before is not kept
        either. Nothing is registered here."""
        did = f.get("deposit")
        if set(f) != {"deposit", "fingerprints"} or not isinstance(did, int) or isinstance(did, bool) or \
                not (f["fingerprints"] == [] or fingerprint_items(f["fingerprints"])):
            return self.json(400, {"error": "send {deposit, fingerprints}: up to three items, at most one password, "
                                            "each {kind, hash (64 lowercase hex), len (8 or more)}"})
        with LOCK:
            row = deposit_waiting(did, agent)
            if not row or not row["released"]:
                return self.json(404, {"error": "Couldn’t find a record of this agent receiving the secret."})
            known = {(r["label"], r["hash"], r["len"]) for r in q(
                "SELECT label, hash, len FROM secrets WHERE label IN (?,?)",
                tuple(fingerprint_label(row["login"], k) for k in ("password", "totp")))}
            value = secret_value(row["login"])
            if value is not None:       # the owner replaced the value: only the value of now, never the one before
                known = {(fingerprint_label(row["login"], x["kind"]), x["hash"], x["len"])
                         for x in json.loads(value["prints"])}
            sent = {(fingerprint_label(row["login"], x["kind"]), x["hash"], x["len"]) for x in f["fingerprints"]}
            password = fingerprint_label(row["login"], "password")
            same = sent <= known and (not any(k[0] == password for k in known) or any(k[0] == password for k in sent))
            if not same:
                log(agent, f"REFUSED delivery {did}: its value is not the one the owner saved as {row['login']}")
                return self.json(409, {"error": "this copy holds another value than the one the owner saved under "
                                                "this reference, so it is not kept"})
            q("UPDATE deposits SET verified=? WHERE id=?", (now(), did))
        return self.json(200, {"ok": True, "deposit": did, "matched": len(sent)})

    def helper_deposit_done(self, agent, did):
        """The helper reports what came of a delivery that it carried: saved (or already there), or why not. The copy
        is dropped either way, and the manager is told with his next read (finish_deposit)."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if len(self.body()) > 4096:
            return self.json(413, {"error": "a delivery report is at most 4 KiB"})
        f = self.form()
        text = report_text(f.get("text"), DEPOSIT_RESULT_MAX)
        ok = f.get("ok") is True
        if secret_hit(text):
            log(agent, "BLOCKED a delivery report that contained a login")
            text = "The helper's report was blocked because it contained a login."
        with LOCK:
            row = deposit_waiting(did, agent)
            if not row:
                return self.json(409, {"error": "no such delivery waits for this agent"})
            if ok and not (row["released"] and (row["verified"] or not q1(
                    "SELECT 1 FROM secrets WHERE label=?", (fingerprint_label(row["login"], "password"),)))):
                ok, text = False, "The vault reported a save that the hub did not see it check."
            finish_deposit(row, ok, (text or "Saved.") if ok else (text or "The vault did not save it."))
        return self.json(200, {"ok": True})

    def helper_vault_read(self, agent):
        """The API keys that this agent reads in its sessions (owner feature secrets, read), for its machine's vault at
        the start of a session: each reference, its variable name and the salts of its fingerprints. No value: the vault
        reads the values itself and registers their fingerprints before it gives them to the session."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent, broker=True):
            return
        purpose = self.form().get("for")
        if shell_off(agent) and purpose != "check":
            # support plan F1: no key reaches a session of an agent whose Shell box is off, whatever its helper read
            # of its box; its checks (support plan F5) still read theirs
            log(agent, "REFUSED a key read for a session: its Shell box is off")
            return self.json(409, {"error": f"a session of {agent} gets no key: its Shell box is off"})
        with LOCK:
            if agents()[agent].get("vault") == "none":
                return self.json(409, {"error": f"{agent} has no credential access"})
            held = read_secrets(agent)
            # A name that two keys have goes to no session: the vault would refuse the whole answer for it, and the
            # agent would lose each of its keys (vault.py read). Only a team.json that no owner write made has one.
            twice = sorted({env for _ref, env in held if [name for _r, name in held].count(env) > 1})
            if twice:
                log(agent, f"REFUSED the keys named {', '.join(twice)} for a session: {agent} reads two keys of one "
                           f"name, and a session has one value for one name")
            found = [{"login": ref, "env": env, "fingerprint_salts": {k: fingerprint_salt(fingerprint_label(ref, k))
                                                                      for k in ("password", "totp")}}
                     for ref, env in held if env not in twice]
            for x in found:         # the key swap: a vault that swaps keys gives such a key as a placeholder
                swap = key_swap_sites(agent, x["login"])
                if swap:
                    x.update(site=swap[0][0], form=swap[1], swap=swap_token(agent, x["login"]))
                    if len(swap[0]) > 1:
                        x["sites"] = list(swap[0])
        if found:
            log(agent, f"vault reads {', '.join(x['env'] for x in found)} for a session")
        return self.json(200, {"ok": True, "secrets": found})

    def helper_vault_swap(self, agent):
        """The key swap: the vault of this agent's machine asks, before it puts a key into one request of a session
        that holds its placeholder, whether the agent still reads this key at this site and in this form now. The
        answer is yes (200) or no (409), and nothing else: no value comes in or goes out, and nothing is written.

        The vault has no agent key at that time, so this route asks for none. The call must come from the agent's own
        machine (calls_from), and it must carry the token that the hub gave that vault with the read (swap_token). An
        agent can get its own token and ask this too: it learns what it holds."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if unplaced(agent):
            return self.no_server(agent)
        if not self.calls_from(machine_of(agent)):
            if self.servers_socket:
                return self.not_from(agent)
            src = self.client_address[0]
            log("hub", f"REFUSED a key swap question from {src} that named {agent}")
            return self.json(403, {"error": f"{src} is not {agent}'s machine"})
        self.works_for(agent)
        sent = self.bearer()            # no key is asked for; one that is sent and is wrong is refused, as on each route
        if sent is not None and not key_matches(agent, sent):
            return self.refuse(agent, "key_mismatch" if agent_key(agent) is not None else "no_key",
                               f"this is not {agent}'s agent key")
        f = self.form()
        ref, site, form, token = (f.get(k) for k in ("login", "site", "form", "swap")) if isinstance(f, dict) else [None] * 4
        if not (isinstance(ref, str) and BWS_REF.fullmatch(ref) and isinstance(site, str) and isinstance(form, str)
                and isinstance(token, str) and re.fullmatch(r"[0-9a-f]{64}", token)):
            return self.json(400, {"error": "send {login, site, form, swap}"})
        ref = ref.lower()
        with LOCK:
            a = agents().get(agent) or {}
            swap_allowed = key_swap_sites(agent, ref)
            good = hmac.compare_digest(token, swap_token(agent, ref)) and agent in agents() \
                and a.get("vault") != "none" and swap_allowed is not None \
                and site in swap_allowed[0] and swap_allowed[1] == form
        if not good:
            if f.get("use") is not False:   # false: the vault asks after a delivery, and no request of a session waits
                log(agent, f"REFUSED a key swap: {agent} does not read {ref} at that site and in that form now")
            return self.json(409, {"error": f"{agent} does not read this key at this site now"})
        # The OS user of this agent's name on a Linux server, as validate_team holds it to one agent of a machine
        # and as the server makes it for each agent, the manager too (hubsetup.agent_user): the user that it kept
        # after a rename, else fleet-<name>. A vault keeps its placeholders by OS user, and a name can change hands
        # on one machine, so the vault takes this yes only for an entry of this user (vault.swap_asks).
        return self.json(200, {"ok": True, "login": ref, "user": a.get("user") or f"fleet-{agent}"})

    def helper_vault_signed(self, agent):
        """**The record of a sign-in in the agent's own browser** (plan 04, S5), from the vault broker of its Linux
        server: the origins of its top-level pages and the cookies of other sites that it set or changed (names, never
        a value; lifecycle.browser_clear_valid). The hub keeps it with the agent's use of that login, for the clear when
        that use ends (signin_clear_sweep). Only for a sign-in job of this agent whose login the broker opened, within
        SIGNIN_RECORD_WINDOW; two records of one login merge."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent, broker=True):
            return
        f = self.form()
        job = f.get("job")
        clear = lifecycle.browser_clear_valid({"origins": f.get("origins"), "cookies": f.get("cookies")})
        if not isinstance(job, int) or isinstance(job, bool) or clear is None:
            return self.json(400, {"error": "job, origins (1 to 50 page addresses) and cookies (at most 200, each "
                                            "{name, domain}) are required"})
        with LOCK:
            row = q1("SELECT * FROM jobs WHERE id=? AND agent=?", (job, agent))
            if not row or row["kind"] != "signin" or not row["released"]:
                return self.json(404, {"error": "Founderizer couldn’t find a sign-in request for this agent that used a saved login."})
            if now() - row["released"] > SIGNIN_RECORD_WINDOW:
                return self.json(409, {"error": "This sign-in has expired. Start again."})
            signin_record_keep(agent, row["login"], row["task"], clear)
        log(agent, f"kept the record of sign-in job {job}: {len(clear['origins'])} site(s), "
                   f"{len(clear['cookies'])} cookie(s) of other sites")
        return self.json(200, {"ok": True, "job": job})

    def helper_vault(self, agent):
        """The vault broker on the agent's machine asks before it opens a login: once, for an open sign-in or
        handover job of this agent with this login."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent, broker=True):
            return
        f = self.form()
        job, kind = f.get("job"), f.get("kind")
        if not isinstance(job, int) or isinstance(job, bool) or kind not in ("signin", "handover", "probe", "create",
                                                                              "capture", "request", "deposit",
                                                                              "withdraw"):
            return self.json(400, {"error": "job and kind (signin, handover, probe, create, capture, request, "
                                            "deposit or withdraw) are required"})
        with LOCK:
            if kind == "deposit":           # owner feature central_vault: job is the delivery's number
                return self.helper_deposit(agent, job, f.get("made_keys") is True)
            if kind == "withdraw":          # owner feature central_vault: job is the withdrawal's number
                return self.helper_withdraw(agent, job)
            row = q1("SELECT * FROM jobs WHERE id=? AND agent=?", (job, agent))
            if not row or row["kind"] != kind:
                return self.json(404, {"error": f"no such {kind} job for this agent"})
            if kind in SAVE_KINDS:
                return self.helper_vault_create(agent, row)
            if kind == "request" and row["released"] and not row["finished"]:
                # The vault asks a second time for a request that it was given. The hub gives it once only, and the
                # first one can have gone out: the outcome is unknown, whatever is reported after this.
                request_unknown(row, "the vault asked for this request a second time.")
                log(agent, f"REFUSED request job {job}: it was given to the vault before")
            if row["finished"] or row["released"]:
                return self.json(409, {"error": "this job has ended or its login was already opened"})
            if kind == "probe":         # owner API 1.9: the logins to probe are the profile's, now; nothing is opened here
                if now() - row["created"] > PROBE_WAIT:
                    return self.json(409, {"error": "this probe job has expired"})
                q("UPDATE jobs SET released=? WHERE id=?", (now(), job))
                logins = sorted(granted_logins(agent)) if agents()[agent].get("vault") != "none" else []
                log(agent, f"vault probe job {job}: {len(logins)} login(s)")
                return self.json(200, {"ok": True, "job": job, "kind": "probe", "logins": logins})
            if agents()[agent].get("vault") != "broker":     # shared broker callers: only an agent with broker access
                return self.json(409, {"error": "this agent has no broker access"})
            if kind == "signin" and not {"browser", "screen"} & set(agents()[agent].get("can", [])):
                # The tool checked it when the job was made. The owner can take the browser away while the job waits.
                return self.json(409, {"error": f"{agent} has no browser"})
            # The grant is checked again now: the owner can end or hold the task, or remove the login, while it waits.
            t = q1("SELECT * FROM tasks WHERE id=?", (row["task"],))
            if not t or t["owner"] != agent or t["state"] in TERMINAL:
                return self.json(409, {"error": "the task of this job has ended"})
            if active_hold(t["id"]):
                return self.json(409, {"error": "the task of this job is paused or stopped"})
            if kind == "request" and t["attempt"] != row["attempt"]:
                return self.json(409, {"error": "the attempt that asked for this request has ended"})
            if kind == "signin":
                if t["attempt"] != row["attempt"]:
                    return self.json(409, {"error": "the attempt that asked for this sign-in has ended"})
                not_holder = "this task does not hold the agent's browser now, so sign_in typed nothing"
                if linux_agent(agent):
                    if browser_active(agent) != t["id"]:
                        return self.json(409, {"error": not_holder})
                else:
                    ag = q1("SELECT alive, alive_ts FROM agents WHERE name=?", (agent,))
                    if (t["needs"] not in ("browser", "screen") or not listed(ag) or
                            now() - ag["alive_ts"] > CFG.get("offline_after", 90) or
                            tref(t["id"]) not in (ag["alive"] or "").split(",")):
                        return self.json(409, {"error": not_holder})
            refused = login_refusal(agent, t, row["login"] or "", "signin" if kind == "request" else row["kind"],
                                    row["target"] or "", confirm=True)       # a request uses a login as a sign-in does
            if refused:
                return self.json(409, {"error": refused})
            if kind == "request" and action_job_row(row):
                # D143: a customer action's job, checked again now: the action is active under the job's own hash,
                # and a write's check still opens it (action_vault_refusal)
                refused = action_vault_refusal(agent, t, row)
                if refused:
                    log(agent, f"REFUSED action job {job}: {refused}")
                    return self.json(409, {"error": refused})
            # (D143: the refusal of a customer task's request job that is no action job waits for Chat and files'
            # task_stranger, which is not on main yet.)
            made = temporary_use(agent, t, row["login"])        # no owner grant, only the task's own create or capture job
            if made and (f.get("creation") != 1 or isinstance(f["creation"], bool)):
                log(agent, f"REFUSED job {job}: its vault does not check the creation of {row['login']}")
                return self.json(409, {"error": "Update Secrets before you let tasks use saved logins without the "
                                                "owner's approval. This version can't verify which logins it created."})
            source = row["login"].lower() if row["login"].startswith("bws://") else None
            if row["login"].startswith("sealed:"):          # the copy's first source login
                copy = q1("SELECT login FROM sealed WHERE id=?", (int(row["login"].split(":", 1)[1]),))
                source = copy["login"] if copy else None
            answer = {"ok": True, "job": job, "task": tref(row["task"]), "kind": kind, "login": row["login"],
                      "source": source,
                      "fingerprint_salts": {k: fingerprint_salt(fingerprint_label(row["login"], k)) for k in ("password", "totp")}}
            if kind == "signin":
                answer["db"] = kv_get("db_id")
            if kind == "handover":
                target = row["target"] or ""
                if agents().get(target, {}).get("vault") != "broker" or not handover_key(target):
                    return self.json(409, {"error": f"{target} doesn't have Secrets set up with a verified transfer key."})
                answer.update(target=target, recipient=handover_key(target), pin=owner_pin(target))
            if made:        # the hub cannot prove the creation: the vault compares this with its own record, then opens
                answer["created_by"] = {"request_id": made["request_id"], "db": kv_get("db_id"), "agent": agent,
                                        "attempt": made["attempt"], "label": made["label"],
                                        "username": made["username"], "url": made["url"]}
                if made["kind"] == "capture":       # a saved key: its binding has the kind and the field, and the page
                    answer["created_by"].update(kind="capture", selector=made["selector"],      # when it has its own
                                                **({"source_url": made["source_url"]} if made["source_url"] else {}))
            if kind == "request":       # call_api: the request's own values, which never change
                answer.update(db=kv_get("db_id"), attempt=row["attempt"], request_id=row["request_id"],
                              method=row["method"], path=row["path"], auth=row["auth"],
                              headers=json.loads(row["headers"] or "{}"),
                              **({"body": row["body"]} if row["body"] is not None else {}),
                              **({"timeout": row["timeout"]} if row["timeout"] else {}))   # plan C7
                minted = (row["target"] or "").startswith("mint:")
                # The key swap: a vault that swaps keys sends this key only as its proxy does (vault.swap_call). A
                # mint (helper_mint) is the hub's own bearer request at the saved mint path, which the broker sends with
                # the real key, no proxy and no redirect, so it names no site and no form: else a reader's mint of a key
                # whose form is not bearer, or whose saved address is not at its site, is refused, and its session
                # does not start (the coordinator's reader, round 2 of the piece "the Manager saves an MCP server").
                swap = None if minted else key_swap_sites(agent, row["login"].lower())
                if swap:
                    answer.update(site=swap[0][0], form=swap[1])
                    if len(swap[0]) > 1:
                        answer["sites"] = list(swap[0])
                server = (TEAM.get("mcp") or {}).get(row["target"][5:]) if minted else None
                if isinstance(server, dict) and server.get("by") == lifecycle.MCP_MARK:
                    # a server of the fleet manager's: its token is made only at its key's site, which its url is at
                    # (Door's reader, round 2), so the vault refuses a saved address at another origin (vault.mint_fits)
                    site = lifecycle.mint_key_site(TEAM, server.get("key"))
                    if row["target"][5:] not in tool_catalog(TEAM, session=True) or not site:
                        log(agent, f"REFUSED request job {job}: {row['target'][5:]} is not at its key's site now")
                        return self.json(409, {"error": f"the MCP server {row['target'][5:]} "
                                                        f"{lifecycle.MINT_OFF_SITE} now"})
                    answer["mint_site"] = site
            q("UPDATE jobs SET released=? WHERE id=?", (now(), job))
        log(agent, f"vault broker opened {row['login']} for {kind} job {job}" +
            (f" (made by {made['kind']} job {made['id']})" if made else ""))
        return self.json(200, answer)

    def helper_deposit(self, agent, did, made_keys=False):
        """The vault asks for the sealed copy of a delivery that this agent's helper carries (owner feature
        central_vault), and gets it with the secret's reference, title and kind and the salts of its fingerprints.
        It can ask again while the delivery waits: a copy that only this machine's vault opens can be given twice, and
        a save under the same reference is the same save. The grant is read again here, as when the copy was sealed:
        a copy whose secret no agent of this machine holds any more is never given (deposit_refusal), and neither is
        a copy that was sealed before the owner replaced the value (value_old). Called with LOCK held.

        made_keys: the vault's own word in this request that it keeps a key that the fleet made out of sessions
        (vault.py deposit). The copy of a delivery that may be such a key (CENTRAL_MADE) is given only with it, also
        when the helper's report says it: a report that a process of the agent forged does not get the copy into a
        vault program from before that rule."""
        row = deposit_waiting(did, agent)
        if not row:
            return self.json(404, {"error": "no such delivery waits for this agent"})
        entry = logins().get(row["login"])
        value = secret_value(row["login"])
        refused = ("this agent has no broker access" if agents()[agent].get("vault") != "broker" else
                   "the owner removed this secret from the catalog" if entry is None else
                   "this machine's pinned vault key changed since this copy was sealed"
                   if store_key(TEAM, row["machine"]) != row["recipient"] else
                   "no agent of this machine holds this secret any more" if not held_on(row["machine"], row["login"])
                   else "the owner replaced this value after this copy was sealed" if value_old(row, value)
                   else "this can be a key that the fleet made, and this vault does not say that it keeps such a key "
                        "out of sessions" if str(row["request_id"]).startswith(CENTRAL_MADE) and not made_keys
                   else None)
        if refused:
            return self.json(409, {"error": refused})
        if not row["released"]:
            q("UPDATE deposits SET released=? WHERE id=?", (now(), did))
        log(agent, f"vault took delivery {did} of {row['login']}")
        # replaces: the owner replaced the value of this reference, and this copy was sealed after it (above). The
        # vault then puts it in the place of the value that an earlier delivery saved there (vault.py deposit).
        return self.json(200, dict({"ok": True, "job": did, "kind": "deposit", "login": row["login"],
                                    "title": entry["title"], "item": entry.get("kind") or "login",
                                    "ciphertext": row["ciphertext"],
                                    "fingerprint_salts": {k: fingerprint_salt(fingerprint_label(row["login"], k))
                                                          for k in ("password", "totp")}},
                                   **({"replaces": True} if value is not None else {})))

    def helper_withdraw(self, agent, wid):
        """The vault asks which secret a withdrawal that this agent's helper carries names (owner feature
        central_vault), and gets its reference and nothing else. It can ask again while the withdrawal waits: a
        removal of what is not there is the same removal. Called with LOCK held."""
        row = withdrawal_waiting(wid, agent)
        if not row:
            return self.json(404, {"error": "no such withdrawal waits for this agent"})
        if agents()[agent].get("vault") != "broker":
            return self.json(409, {"error": "this agent has no broker access"})
        if not row["released"]:
            q("UPDATE withdrawals SET released=? WHERE id=?", (now(), wid))
        log(agent, f"vault took withdrawal {wid} of {row['login']}")
        return self.json(200, {"ok": True, "job": wid, "kind": "withdraw", "login": row["login"]})

    def helper_withdraw_done(self, agent, wid):
        """POST /helper/withdraw/<agent>/<id>: the helper reports what came of a withdrawal that it carried, removed
        (or not there), or why not, and the manager is told with his next read (finish_withdrawal)."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if len(self.body()) > 4096:
            return self.json(413, {"error": "a withdrawal report is at most 4 KiB"})
        f = self.form()
        text = report_text(f.get("text"), DEPOSIT_RESULT_MAX)
        ok = f.get("ok") is True
        if secret_hit(text):
            log(agent, "BLOCKED a withdrawal report that contained a login")
            text = "The helper's report was blocked because it contained a login."
        with LOCK:
            row = withdrawal_waiting(wid, agent)
            if not row:
                return self.json(409, {"error": "no such withdrawal waits for this agent"})
            if ok and not row["released"]:
                ok, text = False, "The vault reported a removal that the hub did not see it ask for."
            finish_withdrawal(row, ok, (text or "Removed.") if ok else (text or "The vault did not remove it."))
        return self.json(200, {"ok": True})

    def helper_vault_create(self, agent, row):
        """The vault asks before it makes a login (create_login) or reads a key from a page (save_key: kind capture,
        with the selector of the field). The answer gives the request's own values, which never change: the vault
        takes the item's name, user name, address and mark only from here. It can ask again while the job is open,
        because a job with an unknown outcome is looked for again. Called with LOCK held."""
        if row["finished"]:
            return self.json(409, {"error": "this job is closed"})
        t = q1("SELECT * FROM tasks WHERE id=?", (row["task"],))
        if not t or t["owner"] != agent or t["state"] in TERMINAL:
            return self.json(409, {"error": "the task of this job has ended"})
        if active_hold(t["id"]):
            return self.json(409, {"error": "the task of this job is paused or stopped"})
        if t["attempt"] != row["attempt"]:
            return self.json(409, {"error": "the attempt that asked for this login has ended"})
        refused = create_refusal(agent, t, confirm=True, kind=row["kind"])     # a capture: also the browser capability
        if refused:
            return self.json(409, {"error": refused})
        if not row["released"]:
            q("UPDATE jobs SET released=? WHERE id=?", (now(), row["id"]))
            log(agent, f"vault confirmed {row['kind']} job {row['id']} ({row['label']})")
        return self.json(200, {"ok": True, "job": row["id"], "task": tref(row["task"]), "kind": row["kind"],
                               "db": kv_get("db_id"), "attempt": row["attempt"],
                               "request_id": row["request_id"],
                               **({"selector": row["selector"]} if row["kind"] == "capture" else {}),
                               **({"source_url": row["source_url"]} if row["source_url"] else {}),
                               "label": row["label"], "username": row["username"], "url": row["url"],
                               "mark": f"fleet-create:{agent}:{row['request_id']}"})

    def helper_vault_created(self, agent):
        """The vault reports the login that it made for a confirmed create or capture job, and gets the salts for its
        fingerprints. The same login again gives the same answer; a job never gets a second login. The record stays
        also when the task has ended meanwhile: the item exists, and the owner must see it."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent, broker=True):
            return
        if len(self.body()) > 4096:
            return self.json(400, {"error": "a created report is at most 4 KiB"})
        f = self.form()
        job, ref = (f.get("job"), f.get("login")) if isinstance(f, dict) else (None, None)
        if not isinstance(f, dict) or set(f) != {"job", "login"} or not isinstance(job, int) or isinstance(job, bool) \
                or not isinstance(ref, str) or not BWS_REF.fullmatch(ref):
            return self.json(400, {"error": "send {job, login}: the job and its bws://<uuid> login"})
        ref = ref.lower()
        with LOCK:
            row = q1("SELECT * FROM jobs WHERE id=? AND agent=?", (job, agent))
            if not row or row["kind"] not in SAVE_KINDS:
                return self.json(404, {"error": "no such create or capture job for this agent"})
            if not row["released"]:
                return self.json(409, {"error": "this job is not confirmed yet"})
            if row["login"] and row["login"] != ref:
                return self.json(409, {"error": "this job already has another login"})
            if not row["login"]:
                try:
                    known = known_login(ref, job)
                except Refusal as e:            # a profile that git does not give now: the report waits
                    log(agent, f"WAIT {row['kind']} job {job}: {e}")     # a profile's or the revision's words
                    return self.json(e.status, refusal_body(e))
                if known:                       # a login from a moment ago is in no profile, label or job
                    log(agent, f"REFUSED {row['kind']} job {job}: the hub already knows the reported login")
                    return self.json(409, {"error": "This account already exists in Founderizer. This task didn’t create it."})
                q("UPDATE jobs SET login=? WHERE id=?", (ref, job))
                log(agent, f"vault made {ref} for {row['kind']} job {job}")
            salts = {k: fingerprint_salt(fingerprint_label(ref, k)) for k in ("password", "totp")}
        return self.json(200, {"ok": True, "job": job, "login": ref, "fingerprint_salts": salts})

    def machine_login(self, agent, lid, post):
        """GET /helper/login/<agent>/<id>: what this machine must do next, and the owner's code once.
        POST: what it made of the sign-in. Only this machine's own helper, with its key."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        try:
            lid = int(lid)
        except (TypeError, ValueError):
            return self.json(404, {"error": "Couldn’t find this sign-in request."})
        if not post:
            with LOCK:
                return self.json(200, login_for_machine(agent, lid))
        try:
            update = login_input(self.form())
        except ValueError as e:
            return self.json(400, refusal_body(e))
        try:
            with LOCK:
                return self.json(200, login_report(agent, lid, update))
        except Refusal as e:
            return self.json(e.status, refusal_body(e))

    def helper_job_done(self, agent, job):
        """The helper reports what came of a sign-in or a handover it was asked to do."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if len(self.body()) > 524288:       # call_api: the vault's 65536 bytes of an answer body, as JSON writes them
            return self.json(413, {"error": "a job report is at most 512 KiB"})
        f = self.form()
        said = " ".join(CONTROL.sub(" ", str(f.get("text") or "")).split())
        text = cut_whole(said, 600) or ("..." if said else "done")      # before secret_hit: jobs.result keeps it
        ok = bool(f.get("ok"))
        if secret_hit(text):
            log(agent, "BLOCKED a helper report that contained a login")
            ok, text = False, "The helper's report was blocked because it contained a login."
        # call_api: the body of the service's answer, before the lock. Every registered value is masked in the whole
        # body first, so that a value across the cut cannot stay in part. A value that is still there in another form
        # (JSON escapes) holds the whole body back. Only then is the body cut.
        answer = f["body"].encode("utf-16", "surrogatepass").decode("utf-16", "replace") if isinstance(f.get("body"), str) else ""
        answer = mask_secrets(answer)
        # `== MASK` is the same statement `secret_hit` used to make here: the hub saw a login in this body and could
        # not say where it was, so none of the body goes out. mask_secrets says that now by masking the whole text
        # (it reads a text with a backslash in it the way secret_hit does), and this route turns it into its own
        # sentence instead of a body that is one mask -- the agent reads why the body is gone.
        answer = None if answer == MASK or secret_hit(answer) else answer
        with LOCK:
            row = q1("SELECT * FROM jobs WHERE id=? AND agent=?", (int(re.sub(r"\D", "", job) or 0), agent))
            if not row or row["finished"]:
                return self.json(409, {"error": "no such job is waiting"})
            if row["kind"] == "request":
                return self.request_done(agent, row, f, ok, text, answer)
            if row["kind"] in SAVE_KINDS:   # made only with the login that the vault reported
                if ok and not row["login"]:
                    ok, text = False, "The vault reported no saved login."
                if not ok and (row["released"] or f.get("unknown") is True):
                    # After the vault's confirmation its one create call can have gone out, and a later refusal says
                    # nothing about it. The job stays open: only the same request looks for the outcome again.
                    q("UPDATE jobs SET unknown=?, result=? WHERE id=?", (now(), text, row["id"]))
                    log(agent, f"helper, {row['kind']} job {row['id']}: outcome not known")
                    job_told(row["id"])
                    return self.json(200, {"ok": True})
            q("UPDATE jobs SET ok=?, result=?, finished=? WHERE id=?", (1 if ok else 0, text, now(), row["id"]))
            lost = q1("SELECT id FROM outcomes WHERE task=? AND tool_call_id=? AND state='unknown'",
                      (row["task"], f"job-{row['id']}"))
            if lost:        # a job that lost_jobs settled as unknown reported after all: its outcome is known now
                settle_outcome(lost["id"], "done" if ok else "not_done", "hub",
                               f"the helper reported it: {cut_whole(text, 200)}")
            job_told(row["id"])
        log(agent, f"helper, {row['kind']} with {row['login']}: {'done' if ok else 'refused'}")
        self.json(200, {"ok": True})

    def request_done(self, agent, row, f, ok, text, answer):
        """The helper's report of a call_api job, in the vault's own words. Completed: the status of the service's
        answer and `answer`, the kept part of its body with every registered value masked (or the reason why the
        vault held the body back). Refused without `unknown`: the vault proved that nothing went out. `unknown`: the
        request can have gone out. A job that already has an unknown outcome stays unknown after a refusal: that
        refusal is about a second question, not about the request. Called with LOCK held."""
        status = f.get("status")
        gone = removed_task(row["task"])    # a call of a removed person's task: its answer is not kept (person_remove)
        if ok and not row["released"]:
            return self.json(409, {"error": "this job was not confirmed, so it has no answer"})
        answered = ok and isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599
        if answered and action_job_row(row):
            # D143: a customer action's answer gets its check and cut before anything is stored, and keeps nothing of
            # the body but the returns values that pass (action_answered)
            action_answered(agent, row, f, status, answer, gone)
            request_settled(row, "done", "the service answered")
        elif answered:
            held = f.get("withheld") if f.get("withheld") in ("key", "binary") else "hub" if answer is None else None
            # Kept for api_text, so cut where no login can be cut in two: a login registered after the answer came is
            # masked there only whole. A body that the vault cut (at 65,536 bytes) first loses the run that it ends in,
            # whose other side the vault left out, so none of a cut body that is one run is kept (the result says so,
            # and the agent asks for less). A run that the hub's cut falls in (a body in compact JSON is one) is kept
            # whole when it ends within API_ANSWER more characters, which holds all of a body that the vault did not
            # cut.
            kept = None if held else cut_whole(without_last_run(answer) if f.get("truncated") is True else answer,
                                               API_ANSWER, keep=API_ANSWER)
            notes = ([{"key": "The vault held the body back: it had the key.",
                       "binary": "The vault held the body back: it is no text.",
                       "hub": "The hub held the body back: it had a registered login."}[held]] if held else []) + \
                (["The body was cut."] if not held and (f.get("truncated") is True or len(kept) < len(answer)) else []) + \
                (["None of it is kept: it is one run of characters with no space across the cut, and a part of it could "
                  "be part of a login. Ask for less of it."] if not held and answer.strip() and not kept else [])
            q("UPDATE jobs SET ok=1, status=?, response=?, result=?, finished=?, unknown=NULL WHERE id=?",
              (status, REMOVED_WORDS if gone and kept is not None else kept, " ".join([f"HTTP {status}."] + notes),
               now(), row["id"]))
            request_settled(row, "done", f"the service answered (HTTP {status})")
            log(agent, f"helper, request job {row['id']}: HTTP {status}")
            if (row["target"] or "").startswith("mint:") and f.get("minted") is False and 400 <= status <= 499 \
                    and status != 429:
                mint_refused(row, status)       # support plan F3: no token, no session, and its slot is free
        elif not ok and (not row["released"] or (f.get("unknown") is not True and not row["unknown"])):
            # The vault never asked for the job, or it proved that nothing went out.
            q("UPDATE jobs SET ok=0, result=?, finished=? WHERE id=?", ("The request was not sent: " + text, now(), row["id"]))
            log(agent, f"helper, request job {row['id']}: not sent")
        else:
            request_unknown(row, text)
            log(agent, f"helper, request job {row['id']}: outcome not known")
        job_told(row["id"])
        return self.json(200, {"ok": True})

    def helper_events(self, agent):
        """Runtime thread records from the agent's own helper. Each (task, attempt, session, seq) is stored once."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        if len(self.body()) > 65536:
            return self.json(413, {"error": "a batch is at most 64 KiB"})
        f = self.form()
        events, session = f.get("events"), f.get("session")
        if not isinstance(events, list) or len(events) > 100 or not isinstance(session, str) or not UUID_TEXT.fullmatch(session):
            return self.json(400, {"error": "a batch needs a session UUID and at most 100 events"})
        if isinstance(f.get("task"), str) and CONVERSATION_WINDOW.fullmatch(f["task"]):
            # AUTONOMY.md P2: a conversation's session with the agent's tools, whose records are its tasks'
            return self.json(*conversation_records(agent, int(f["task"][2:]), f.get("generation"), f.get("attempt"),
                                                   session, events))
        try:
            tid, attempt = parse_task(f.get("task")), int(f.get("attempt"))
        except (ToolError, TypeError, ValueError):
            return self.json(400, {"error": "task and attempt are required"})
        if f.get("generation") != kv_get("db_id"):
            return self.json(409, {"error": "hub generation changed"})
        t = q1("SELECT * FROM tasks WHERE id=? AND owner=?", (tid, agent))
        if not t or not 1 <= attempt <= t["attempt"]:
            return self.json(409, {"error": "no such task attempt for this agent"})
        records = [r for r in (clean_record(e) for e in events) if r]
        key = (tid, attempt, session)
        limits, stored, signed_out, taken = [], 0, False, []
        error, failed = None, None      # the error of the turn that is read now; (seq, error) of a turn that failed
        with LOCK:
            last = q1("SELECT COALESCE(MAX(seq),0) m FROM thread_events WHERE task=? AND attempt=? AND session=?", key)["m"]
            if raw_gone(tid):
                # F14-3: the sweep let go of this task's records and is past it, so what comes late would stay for
                # good: nothing is stored, and the batch is taken, as a record at or below last is skipped
                return self.json(200, {"ok": True, "stored": 0, "last_seq": max([last] + [
                    e["seq"] for e in events if isinstance(e, dict) and isinstance(e.get("seq"), int)
                    and not isinstance(e["seq"], bool)])})
            before = turn_state(tid, attempt)
            state = turn_records(before, session, records, now())
            # a task of a removed person's conversation: what its session still sends is kept with no word, as
            # person_remove left the records that were there (removed_record, removed_turn), and the turn-end check
            # below reads the state with no word too
            gone = removed_task(tid)
            if gone:
                state = json.loads(removed_turn(json.dumps(state)))
            with area("activity"), committed():         # thread records: the apps read them on their own clock
                if state != before:
                    DB.execute("UPDATE attempts SET turn=? WHERE task=? AND attempt=?", (json.dumps(state), tid, attempt))
                for seq, ts, kind, data in records:
                    if seq <= last:
                        continue
                    if kind == "error" and data["code"] == "usage_limit":
                        limits.append((data, ts))
                    if kind == "error" and data["code"] == AUTH_FAILED:
                        signed_out = True
                    taken.append((seq, ts, kind, data))
                    if kind == "error":
                        error = data
                    elif kind == "result":
                        failed, error = ((seq, error) if data["stop_reason"] == "error" else failed), None
                    # Every record is kept, however long the attempt (AUTONOMY.md P6): the cap of 5,000 and its
                    # `truncated` marker are gone, and a marker an older release wrote stays where it is.
                    kept = json.dumps(stored_step(key, seq, kind, data))
                    if DB.execute("INSERT OR IGNORE INTO thread_events(task,attempt,session,seq,ts,type,data,created) "
                                  "VALUES(?,?,?,?,?,?,?,?)",
                                  (*key, seq, ts, kind, removed_record(kept) if gone and kind != "session" else kept,
                                   now())).rowcount:
                        stored += 1
            last = max([last] + [e["seq"] for e in events if isinstance(e, dict) and isinstance(e.get("seq"), int)
                                 and not isinstance(e["seq"], bool)])      # skipped records count as taken
            if stored and attempt == t["attempt"] and t["state"] not in TERMINAL:
                with area("activity"):
                    activity(tid)
            left = [start_limit(agent, data["resets_at"], tid, ts, attempt, session) for data, ts in limits]
            if attempt == t["attempt"] and t["state"] not in TERMINAL:
                sign_in_refusal_note(tid, attempt, taken, now(), agents()[agent].get("runtime"), left=any(left))
            if own_runtime_task(agents()[agent], t["needs"]):
                account_refusal_note(agent, left_records(agent, taken, session, tid, attempt), now())
            if signed_out:
                # A turn that its provider refused for want of a sign-in: the machine's reading says so on its own
                # clock, up to five minutes later, and the hold and the line's word wait for that reading
                # (runtime_signed_out). So it is asked for now.
                status_now(agent)
            same = (before or {}).get("session") == session
            started = not (before or {}).get("running") and (state.get("running") or
                                                               state["turns"] > ((before or {}).get("turns", 0) if same else 0))
            if attempt == t["attempt"] and started:
                q("UPDATE tasks SET nudge_level=0 WHERE id=? AND nudge_level=2", (tid,))     # plan C9: a new turn
                for r in q("SELECT id, created FROM reminders WHERE task=? AND done=0", (tid,)):
                    if (before or {}).get("at") and before["at"] > r["created"]:
                        # a turn after the one that set it: awake, since the newest such turn (parked; task_since)
                        kv_set(f"park_ended:{r['id']}", now())
            if attempt == t["attempt"] and state["turns"] > ((before or {}).get("turns", 0)
                                                             if (before or {}).get("session") == session else 0):
                unanswered(agent, now(), tid)       # plan C8: a turn of the task's session ended
                turn_end_check(q1("SELECT * FROM tasks WHERE id=?", (tid,)), state, now())      # plan C9
            if not failed and app_server_task(agents()[agent], t["needs"]) and attempt == t["attempt"]:
                # The hub can stop after it stores the terminal record but before it saves the hold. The reader
                # reconnects with an empty batch to get last_seq; recover the hold before acknowledging that record.
                ended = q1("SELECT seq, type, data FROM thread_events WHERE task=? AND attempt=? AND session=? "
                           "AND type IN ('error','result') ORDER BY seq DESC LIMIT 1", key)
                if ended and ended["type"] == "result" and json.loads(ended["data"]).get("stop_reason") == "error":
                    failed = (ended["seq"], None)
            if failed:
                screen_failed(key, *failed)
        return self.json(200, {"ok": True, "stored": stored, "last_seq": last})

    def helper_limit(self, agent):
        """A usage limit that the helper read in a session with no task, such as the manager's. A limit of a runtime
        that the agent no longer runs is not held (owner feature runtime_switch): until its update, the helper of a
        switched agent still reads the previous runtime's session, whose account is not the new runtime's. `account`:
        the one that the session started on (account_left); an earlier helper sends none."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        f = self.form()
        reset, runtime, at, account = f.get("resets_at"), f.get("runtime"), f.get("at"), f.get("account")
        for name, value in (("resets_at", reset), ("at", at)):
            if value is not None and (not isinstance(value, (int, float)) or isinstance(value, bool)
                                      or not math.isfinite(value)):
                return self.json(400, {"error": f"{name} must be a number or null"})
        if runtime is not None and not isinstance(runtime, str):
            return self.json(400, {"error": "runtime must be a runtime name or null"})
        if account is not None and not isinstance(account, str):
            return self.json(400, {"error": "account must be an account key or null"})
        with LOCK:
            # The helper reads the manager's whole transcript again after a restart, so a report can be of an episode
            # that the hub held or ended already: with a reset time, that one starts nothing (plan C1, in place of the
            # helper's 15-minute age test, which dropped a limit the helper saw late). With no reset time nothing names
            # the episode: its report starts nothing while its hold is open (start_limit), and the helper sends such a
            # record only while it is less than 900 seconds old (fleet.py, report_limit). So one case starts a second
            # hold of an hour: a usage reading ended a hold of the first hour, and the helper started again in that
            # time. The next reading that shows the windows open ends that hold too, except under the brake, in the day
            # after readings ended a hold of the account before its reset (limit_reading). And an episode can end
            # before its reset (limit_reading, leave_limit): a turn refused after that end, by the time of its record
            # (`at`; an earlier helper sends none), is a new limit with the same reset, and holds the agent again. One
            # refused before the end that readings gave starts nothing, whatever reset it names (start_limit).
            seen = reset is not None and q1("SELECT 1 FROM agent_limits WHERE agent=? AND until=? AND reset_known>0 "
                                            f"AND {LIMIT_ROUTE_SQL}='primary' AND (ended IS NULL OR ? IS NULL OR "
                                            "ended>=?)", (agent, reset, at, at))        # its own route
            if (runtime is None or runtime == agents()[agent].get("runtime")) and not seen:
                start_limit(agent, reset, at=at, account=account)
            lim = active_limit(agent)
        return self.json(200, {"ok": True, "until": lim["until"] if lim else None})

    def helper_turn(self, agent):
        """The turn starts and ends of an agent's standing session, with no content (plan C1): the manager's, from one
        batch of its records, and an owner chat's (helper feature chat_turns, fleet.Helper.report_chat_turns), each end
        at the time of its own row: the newest of each. The hub keeps the newest of each, never one later than its own clock, so a helper that
        reads the whole transcript again after a restart moves nothing back. No screen shows them, but one reads a
        turn end: the first one after the manager read a chat message of the owner's is where the apps stop saying
        that it works on that message (turn_ended_after), so that one counts as a change the owner sees. Every other
        mark stays quiet."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        f = self.form()
        marks = {k: f.get(k) for k in ("started", "ended")}
        if all(v is None for v in marks.values()) or any(v is not None and not finite(v) for v in marks.values()):
            return self.json(400, {"error": "started or ended must be a time in seconds"})
        t0 = now()
        # The helper's clock (`now`, its time at the send): each time of the report is on it, and the hub's own is t0
        skew = t0 - f["now"] if finite(f.get("now")) else 0.0
        marks = {k: None if v is None else v + skew for k, v in marks.items()}
        # owner feature chat_stop: the time of the newest end of the batch whose stop reason was no end_turn, and the
        # ids of the messages that its turn read (cut_reads, fleet unfinished_turn_reads up to that end)
        cut_end = f["cut_end"] + skew if finite(f.get("cut_end")) else None
        cut_reads = f.get("cut_reads")          # none in a report of an earlier build (chat_stop_cut_end)
        cut_reads = json.dumps(sorted({i for i in cut_reads if type(i) is int and 0 < i < 2 ** 63})[-HANDOVER_MAX:]) \
            if isinstance(cut_reads, list) else None
        with LOCK, area("quiet"):
            end = None if marks["ended"] is None else min(marks["ended"], t0)
            news = end is not None and end > turn_ended(agent) and \
                turn_ended_after(agent, end) != turn_ended_after(agent)
            for k, v in marks.items():
                if v is not None and min(v, t0) > float(kv_get(f"turn_{k}:{agent}") or 0):
                    with area("state" if news and k == "ended" else "quiet"):
                        kv_set(f"turn_{k}:{agent}", min(v, t0))
            if cut_end is not None and min(cut_end, t0) > float(kv_get(f"turn_cut:{agent}") or 0):
                with area("quiet"):     # for a press's end at this or a later turn end (chat_stop_cut_turn)
                    kv_set(f"turn_cut:{agent}", min(cut_end, t0))
                    kv_set(f"turn_cut_reads:{agent}", cut_reads)
            # the newest normal end (a report holds its cut ends, then its normal ones), and the newest cut end before
            # it, which bounds what that normal turn read (chat_stop_newest_normal_end). Reports come in order, so a
            # normal end that is not newer than the newest cut end is one sent again (a helper that started again, a
            # pass after a report that failed), on a new clock pair: it moves neither.
            if end is not None and end > float(kv_get(f"turn_cut:{agent}") or 0) and \
                    end > float(kv_get(f"turn_normal:{agent}") or 0):
                with area("quiet"):
                    kv_set(f"turn_normal:{agent}", end)
                    kv_set(f"turn_normal_cut:{agent}", min(float(kv_get(f"turn_cut:{agent}") or 0), end))
            # the reads that a normal turn end finished (B-367): first what an older hub's switch left, then these
            finished = f.get("reads")
            with transaction():
                return_reads(agent)
                close_reads(agent, {i for i in finished if isinstance(i, str)} if isinstance(finished, list) else set())
            if end is not None:         # owner feature chat_stop: a press that cut the turn that ended now
                with area("state"):
                    chat_stop_turn_end(agent, end, t0)
        return self.json(200, {"ok": True})

    def helper_presence(self, agent):
        """A ping of the helper's presence thread (plan C2): its main loop is inside one named step, so it cannot poll,
        and it is alive. It keeps the helper online, sends its window list when tmux answered, and is kept for
        see_team and see_capacity (presence_of). The ping after the first of one step tells the requesters of the
        work queued behind it (presence_ping)."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        f = self.form()
        step, task, age, alive = f.get("step"), f.get("task"), f.get("age"), f.get("alive")
        if not isinstance(step, str) or not step.strip() or len(step) > 120 or \
                not isinstance(age, (int, float)) or isinstance(age, bool) or not math.isfinite(age) or age < 0 or \
                (task is not None and not (isinstance(task, str) and re.fullmatch(r"T-[1-9][0-9]{0,17}", task))) or \
                (alive is not None and not isinstance(alive, str)):
            return self.json(400, {"error": "step (1 to 120 characters) and age (seconds) are required; task (T-<id>) "
                                            "and alive (the window list) are optional"})
        touch(agent)
        if alive is None:
            with area("quiet"):     # tmux did not answer: the windows are not known now, and no list is read
                q("UPDATE agents SET alive_ts=NULL WHERE name=?", (agent,))
        elif window_list_write(agent, alive, self.came) and agent == manager_name():
            # By the time of this ping, as after a poll: a time ahead of the clock would call this helper silent, and so
            # would the time now, when the list waited for LOCK for longer than offline_after since touch.
            manager_flag_update(arrival(self.came))
        with LOCK:
            t0 = arrival(self.came)     # its age is of the time at which it came: each step above can wait for LOCK
            presence_ping(agent, " ".join(CONTROL.sub(" ", step).split()), task, t0 - age, t0)
        return self.json(200, {"ok": True})

    def helper_control(self, agent):
        """The helper reports what came of a pause or stop: confirmed or not, after it sent every record."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        f = self.form()
        try:
            hold_id = int(f.get("hold"))
        except (TypeError, ValueError):
            return self.json(400, {"error": "hold is required"})
        ended = f.get("ended", 0)       # command processes the helper ended; an older helper does not send it
        if isinstance(ended, bool) or not isinstance(ended, int) or ended < 0:
            return self.json(400, {"error": "ended must be a whole number"})
        flushed = f.get("flushed") if isinstance(f.get("flushed"), list) else []
        with LOCK:
            h = q1("SELECT h.*, t.owner FROM holds h JOIN tasks t ON t.id=h.task WHERE h.id=?", (hold_id,))
            if not h or h["owner"] != agent:
                return self.json(404, {"error": "no such hold for this agent"})
            if h["state"] != "requested":
                return self.json(409, {"error": "this hold is not waiting for the helper"})
            for item in flushed:
                if not isinstance(item, dict) or not isinstance(item.get("last_seq"), int):
                    return self.json(400, {"error": "flushed items need session and last_seq"})
                have = q1("SELECT COALESCE(MAX(seq),0) m FROM thread_events WHERE task=? AND attempt=? AND session=?",
                          (h["task"], h["attempt"], str(item.get("session"))))["m"]
                if have < item["last_seq"] and not q1("SELECT 1 FROM thread_events WHERE task=? AND attempt=? AND session=? "
                                                     "AND seq=0", (h["task"], h["attempt"], str(item.get("session")))):
                    return self.json(409, {"error": "send the session's records before the result"})
            confirmed = f.get("confirmed") is True
            detail = text_field(f.get("detail"), 300, False) or ("stopped" if confirmed else "not confirmed")
            state = settle_hold(h, confirmed, detail, f.get("ran") is True, ended)
            restart_continue(hold_id)       # restart_task: a confirmed stop is followed by one new attempt
        return self.json(200, {"ok": True, "state": state})

    def helper_chat_stop(self, agent):
        """The helper's answer to the event chat_stop (owner feature chat_stop, fleet.Helper.chat_stop): whether the
        interrupt took (`confirmed`), its words (`detail`), the messages that the cut turn had read (`reads`), and from
        the same read of the session's conversation file the time of its last normal turn end (`normal_end`) and of the
        newest end that was not normal before it (`normal_cut`), on the
        helper's clock (`now`, its time at the send: the hub converts with its own time minus that). 404
        for a press of another agent, 409 for a press that does not wait for the helper. A confirmed answer settles
        the press as stopped and makes those messages unread again (chat_stop_unread), in one transaction; else it is
        not_confirmed, and a press again can try once more (chat_stoppable). Either write is a change that the apps
        see: a stop that is over ends the line "Thinking" (turn_ended_after), and one that is not gives Stop again."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        f = self.form()
        stop, reads, cut = f.get("stop"), f.get("reads", []), f.get("cut") is True
        if isinstance(stop, bool) or not isinstance(stop, int) or not isinstance(reads, list) or \
                len(reads) > HANDOVER_MAX or any(isinstance(i, bool) or not isinstance(i, int) for i in reads):
            return self.json(400, {"error": f"stop is the number of the press, and reads a list of at most "
                                            f"{HANDOVER_MAX} message ids"})
        confirmed = f.get("confirmed") is True
        detail = text_field(f.get("detail"), 300, False) or ("stopped" if confirmed else "not confirmed")
        skew = now() - f["now"] if finite(f.get("now")) else 0.0
        normal_end = f["normal_end"] + skew if finite(f.get("normal_end")) else None
        # and the newest end that was not normal before it, in the same read (an answer of an earlier build: none)
        normal_cut = f["normal_cut"] + skew if finite(f.get("normal_cut")) else None
        with LOCK:
            row = q1("SELECT * FROM chat_stops WHERE id=?", (stop,))
            if not row or row["agent"] != agent:
                return self.json(404, {"error": "no such press of Stop for this agent"})
            # An answer names the time of its event (`created`): one that the helper kept for an earlier event of this
            # row (the hub took it and its reply was lost, then the owner pressed again) is no answer to the press
            # now, whose event must still reach the helper. An answer with no time is of a helper of an earlier build.
            event = q1("SELECT extra FROM events WHERE id=?", (row["event"],)) if row["event"] else None
            current = json.loads(event["extra"] or "{}").get("created") if event else None
            if "created" in f and current is not None and f.get("created") != current:
                return self.json(409, {"error": "this answer is of an earlier event of this press of Stop"})
            # A press that the hub settled at the read of the owner's correction before this answer came (the
            # answer's send failed, and its helper typed the correction's signal): an answer that cut gives the cut
            # turn's reads now, up to that read, and changes nothing else
            late = row["state"] == "stopped" and row["detail"] == CHAT_STOP_LATE and not row["cut"] and cut
            if row["state"] != "requested" and not late:
                return self.json(409, {"error": "this press of Stop does not wait for the helper"})
            # only a turn that the helper cut (`cut`: a key of it went to a turn that ran), by this answer or by an
            # earlier one of the same press (an interrupt that took after its answer said not_confirmed): a turn
            # that ended by itself, or no turn, finished what it read. The ids of each answer that cut are kept
            # (chat_stops.reads) for each end of the press.
            cut_any = cut or bool(row["cut"])
            # the ids of each answer that cut, less those that a normal end which the hub or this answer knows
            # handled (a second Esc can come after its first turn ended normally; in a resumed conversation the
            # answer can show the old session's normal end before the hub has it). A confirmed answer's own reads
            # come again whatever ended since.
            kept = sorted(set(chat_stop_kept(row)) | (set(reads) if cut else set()))
            kept = chat_stop_unhandled_by(agent, kept, normal_end, normal_cut)
            if late and not confirmed:
                # The Esc did not take, and the hub settled the press at the read of the correction: the same running
                # turn read it, and no read ends a press. Its turn end does.
                again = chat_stop_wait_turn_end(agent, row, detail, now(), reads=reads, normal_end=normal_end,
                                                normal_cut=normal_cut)
                log(agent, f"S-{stop}: Stop NOT confirmed after the read of a newer message: {detail}" +
                    (f"; {', '.join(f'M-{i}' for i in again)} unread again" if again else ""))
                state = q1("SELECT state FROM chat_stops WHERE id=?", (stop,))["state"]
                return self.json(200, {"ok": True, "state": state, "unread": again})
            state = "stopped" if confirmed or late else "not_confirmed"
            # An answer that is not confirmed after the press's end came ends the press now, by the rule of that end, as
            # chat_stop_turn_end ends it.
            ended, also = None, None
            if not confirmed and not late and chat_stop_ends_now(agent, row, reads if cut else (), normal_end):
                also = chat_stop_cut_turn(agent, row, kept, normal_end, normal_cut) if cut_any else None
                ended, state = CHAT_STOP_TURN_END, "stopped"
            with transaction():
                if late:
                    DB.execute("UPDATE chat_stops SET cut=1, reads=? WHERE id=?", (json.dumps(kept), stop))
                    again = chat_stop_end_rows(agent, reads)       # confirmed: its own reads, as below
                else:
                    # a confirmed answer names the reads after the last normal end of the file that runs now: the
                    # rows of this press and of each older one that it ends that no known normal end handled come
                    # with them (a turn cut since, a session that went away)
                    older = chat_stop_older_ended(agent, row, normal_end) if confirmed and cut_any else []
                    gone = chat_stop_confirmed_reads(agent, kept, older, normal_end, normal_cut) \
                        if confirmed and cut_any else []
                    DB.execute("UPDATE chat_stops SET state=?, settled=?, detail=?, cut=?, reads=? WHERE id=? AND "
                               "state='requested'", (state, now(), ended or detail, int(cut_any), json.dumps(kept),
                                                     stop))
                    again = chat_stop_end_rows(agent, sorted(set(reads) | set(gone))) if confirmed and cut_any else \
                        chat_stop_end_rows(agent, also) if also is not None else []
                    if older:
                        # the older presses that this answer ends (chat_stop_older_ended), with the rows that they
                        # gave above, so that their turn ends give nothing a second time
                        DB.execute(f"UPDATE chat_stops SET state='stopped', settled=?, detail=? WHERE "
                                   f"state='not_confirmed' AND id IN ({','.join('?' * len(older))})",
                                   (now(), CHAT_STOP_NEWER, *[o["id"] for o in older]))
            log(agent, f"S-{stop}: Stop {'confirmed' if confirmed or late else 'NOT confirmed'}: {detail}" +
                (f"; {', '.join(f'M-{i}' for i in again)} unread again" if again else ""))
        return self.json(200, {"ok": True, "state": state, "unread": again})

    def hook_activity(self, agent, task):
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        data = self.form()
        try:
            task, attempt = conversation_hook(agent, task, data.get("attempt"))     # AUTONOMY.md P2
            tid = parse_task(task)
            with LOCK:
                t = fence(agent, tid, (data.get("generation"), task, attempt))
                if t["state"] not in TERMINAL:
                    activity(tid, str(data.get("tool_name") or "tool")[:40])
        except ToolError as e:
            return self.json(409, refusal_body(e))
        self.json(200, {})

    def hook_permission(self, agent, task):
        """Claude Code's PermissionRequest hook, and the runners' permission requests: hold the request until the
        requester decides. A hook that names `poll` (plan C7) gets the decision, or `pending` with the prompt's id
        within HOOK_POLL, and asks again for that prompt until a decision, a hold or the end of its task: a prompt
        never expires, and no hub thread is held between the asks. A hook from before plan C7 keeps the old wait of
        hook_wait and its expiry."""
        if agent not in agents():
            return self.json(404, {"error": "unknown agent"})
        if not self.allowed(agent):
            return
        data = self.form()
        task, attempt = conversation_hook(agent, task, data.get("attempt"))         # AUTONOMY.md P2
        data = dict(data, attempt=attempt)
        poll = data.get("poll") is True
        if not poll and self.long_counted:  # a hook from before plan C7: STOPPING does not end its wait of hook_wait,
            self.long_counted = False       # so it is an open request, and no gap (switch_gap; Sage's T-9306 F3)
            calls_waiting(-1)
        tool = str(data.get("tool_name") or "tool")[:80]
        tool_input = data.get("tool_input") or {}
        whole = json.dumps(tool_input, sort_keys=True)
        # "the same request" for an "always" answer: the whole command for a shell call, else the whole input
        basis = str(tool_input["command"]) if isinstance(tool_input, dict) and tool_input.get("command") else whole
        key = hashlib.sha256(basis.encode()).hexdigest()
        shown = basis
        try:
            tid = parse_task(task)
        except ToolError:
            tid = 0
        t = q1("SELECT * FROM tasks WHERE id=?", (tid,))
        requester = t["requester"] if t else manager_name()

        def reply(decision, message=""):
            d = {"behavior": decision}
            if decision == "deny":
                d["message"] = message or "Denied by your requester."
            self.json(200, {"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": d}})

        try:
            fence(agent, tid, (data.get("generation"), task, data.get("attempt")))
            if not t or t["state"] in TERMINAL:
                raise ToolError("STOP: task is closed.")
            if active_hold(tid):
                raise ToolError(f"STOP: {tref(tid)} is {held_word(active_hold(tid))}. Stop now and wait.")
        except ToolError as e:
            return reply("deny", str(e))
        if w1_run_task(t):
            # W1 4: a run of a duty with a person never waits on a prompt that nobody reads: it is refused at once,
            # and the run ends, with the line that its person reads (w1_could_not)
            with LOCK:
                w1_run_end(tid, W1_PROMPT, running=True)
            return reply("deny", f"STOP: {tref(tid)} ended: {W1_PROMPT}. Stop now.")
        if secret_hit(whole):
            log(agent, "BLOCKED a command that contained a login")
            return reply("deny", "Blocked: this command contains a login. Never handle a login as text. "
                                 "Use sign_in or hand_over with the login's name.")
        # T-11478: the session's helper masked the value of a token of the session's own here (fleet.ask_permission),
        # one that this hub does not hold to find (a GitHub token, FLEET_HELPER_TOKEN), and names its variable. It is
        # refused as a login is, before a prompt keeps or shows any of it: a masked GH_TOKEN that the owner registered
        # as a login is refused as it was before the mask, and the requester never decides on a command it cannot read.
        hidden = sorted({n for n in data.get("hidden") or [] if isinstance(n, str) and ENV_NAME.fullmatch(n)}) \
            if isinstance(data.get("hidden"), list) else []
        if hidden:
            log(agent, f"BLOCKED a command that contained the value of {', '.join(hidden)}")
            return reply("deny", f"Blocked: this command contains the value of {', '.join(hidden)}. Never put a "
                                 "token's value in a command, a file or a note: a command reads it from its variable.")
        with LOCK:
            try:
                t = fence(agent, tid, (data.get("generation"), task, data.get("attempt")))
                if t["state"] in TERMINAL:
                    raise ToolError("STOP: task is closed.")
            except ToolError as e:
                return reply("deny", str(e))
            rule = remembered(agent, tool, key)
            if rule:
                log("hub", f"answered {agent}'s permission prompt from memory: {rule['decision']}")
                return reply(rule["decision"])
            p = None
            if poll:        # the same prompt again: the one this hook was given, or the open one of this request
                asked = re.fullmatch(r"P-(\d+)", str(data.get("prompt") or ""))
                p = (q1("SELECT * FROM prompts WHERE id=? AND agent=? AND task=? AND kind<>'code'",
                        (int(asked.group(1)), agent, tid)) if asked else None) or \
                    q1("SELECT * FROM prompts WHERE agent=? AND task=? AND key=? AND decision IS NULL AND "
                       "kind<>'code' ORDER BY id DESC", (agent, tid, key))
            if p:
                pid = p["id"]
            else:
                pid = ins("INSERT INTO prompts(task,agent,tool,input,key,created,polls) VALUES(?,?,?,?,?,?,?)",
                          (tid, agent, tool, shown, key, now(), 1 if poll else None))
                if t and t["state"] == "working":
                    q("UPDATE tasks SET state='input-required', waiting_on=? WHERE id=?", (f"P-{pid}", tid))
                emit(requester, "say",
                     f"[hub] Permission prompt P-{pid} from {agent} on {tref(tid)}: it wants to use {tool}: {shown} "
                     f"-- Decide with decide_permission(prompt_id=\"P-{pid}\", decision=\"allow\" or \"deny\"" +
                     (", always=true or false)." if not (t and t["peer"]) or requester == manager_name() else
                      "): a prompt of a task that a peer was given is decided one at a time."),
                     task=tid or None)
        deadline, topic = now() + (HOOK_POLL if poll else CFG["hook_wait"]), f"perm:{pid}"
        while now() < deadline:
            since = TOPICS.seq(topic)       # a decision wakes it (WaitTopics), and no clock reads the prompt again
            if q1("SELECT decision FROM prompts WHERE id=?", (pid,))["decision"] or poll and STOPPING.is_set():
                break
            TOPICS.wait((topic,), since, deadline - now(), stop=poll)
        with LOCK:      # decide and expire under one lock, so a late decision is refused, never lost
            try:
                t = fence(agent, tid, (data.get("generation"), task, data.get("attempt")))
                if t["state"] in TERMINAL:
                    raise ToolError("STOP: task is closed.")
            except ToolError as e:
                # The task moved on while this waited: it ended, or a new session replaced one that was lost at its
                # prompt. Nobody can use a decision now, so the prompt ends here and the task no longer waits on it.
                # It used to stay input-required on P-<id> for the rest of its life, and its silence was never nudged.
                # A decision given meanwhile reached nobody, and its decider was told it was given: so it hears that
                # it was not. The reason also keeps a later decision from being passed to the new session, which
                # never asked (late_permission_word).
                gone = q1("SELECT decision FROM prompts WHERE id=?", (pid,))["decision"]
                q("UPDATE prompts SET decision=COALESCE(decision, 'expired'), decided=COALESCE(decided, ?), "
                  "reason=COALESCE(NULLIF(reason, ''), ?) WHERE id=?", (now(), PROMPT_REPLACED, pid))
                q("UPDATE tasks SET state='working', waiting_on=NULL WHERE id=? AND state='input-required' "
                  "AND waiting_on=?", (tid, f"P-{pid}"))
                with transaction():
                    secret_rewait(tid)      # the owner's secret holds it still (secret_requests)
                still = q1("SELECT state FROM tasks WHERE id=?", (tid,))
                if gone in ("allow", "deny") and still and still["state"] not in TERMINAL:
                    emit(requester, "say", f"[hub] Your {gone} on P-{pid} reached no session: the session of "
                         f"{tref(tid)} that asked was replaced before it came, so {tool} did not run. The new session "
                         f"asks again if it needs it.", task=tid)
                return reply("deny", str(e))
            row = q1("SELECT decision, reason FROM prompts WHERE id=?", (pid,))
            if not row["decision"] and poll:        # no decision yet: the hook asks again for the same prompt
                return self.json(200, {"pending": True, "prompt": f"P-{pid}"})
            if not row["decision"]:
                q("UPDATE prompts SET decision='expired', decided=? WHERE id=?", (now(), pid))
            if t:
                q("UPDATE tasks SET state='working', waiting_on=NULL WHERE id=? AND state='input-required' AND waiting_on=?",
                  (tid, f"P-{pid}"))
                with transaction():
                    secret_rewait(tid)      # the owner's secret holds it still (secret_requests)
                activity(tid)
        if not row["decision"]:
            log("hub", f"P-{pid} got no decision in {int(CFG['hook_wait'])}s; {agent} was told no")
            forward = expiry_forward(tid, key)
            emit(requester, "say", f"[hub] P-{pid} from {agent} on {tref(tid)} expired without a decision. "
                                   f"{agent} was told no for now, and that it may run the same thing again, which "
                                   f"asks you once more. decide_permission on P-{pid} decides nothing now: it passes "
                                   f"your word to that session, because a message of yours would not reach it.",
                 task=tid or None)
            emit(agent, "say", f"[hub] P-{pid} expired: nobody decided in {int(CFG['hook_wait'])}s, so {tool} was "
                               f"refused for now and did not run. {forward}", task=tid)
            return reply("deny", f"No decision arrived in {int(CFG['hook_wait'])} seconds, so the answer is no for now. "
                                 f"{forward}")
        try:
            fence(agent, tid, (data.get("generation"), task, data.get("attempt")))
        except ToolError as e:
            return reply("deny", str(e))
        if row["decision"] not in ("allow", "deny"):    # it ended before a decision: replaced, or moved to the screen
            return reply("deny", row["reason"] or f"P-{pid} ended without a decision, so {tool} did not run.")
        # a narrowed pair's task (tasks.scope_person) reads none of its decider's words, as late_permission_word, and a
        # person's task neither
        narrowed = t is not None and (t["scope_person"] is not None or apart_task_person(tid) is not None)
        reply(row["decision"], "Denied by your requester" + (f": {row['reason']}" if row["reason"] and not narrowed
                                                             else "."))
