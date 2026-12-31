# hub/owner_knowledge.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the
# one namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds practice site;
# who is calling and which names the hub answers to; http; the owner's knowledge files in the hub's store; machines.

import base64, bisect, collections, contextlib, hashlib, hmac, html, html.parser, http.client, ipaddress, json
import lifecycle, math, os, re, refusal_words, releases, secrets, shutil, signal, socket, sqlite3, stat, subprocess
import threading, time, unicodedata, urllib.error, urllib.parse, urllib.request


# ---------------------------------------------------------------- practice site

def site_page(title, body):
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>{esc(title)}</title></head>"
            f"<body style='font:16px sans-serif;margin:40px'><h1>{esc(title)}</h1>{body}</body></html>")


LOGIN_FORM = ("<form method='post' action='/site/login'>"
              "<p><label>Username <input type='text' name='username' autocomplete='username'></label></p>"
              "<p><label>Password <input type='password' name='password' autocomplete='current-password'></label></p>"
              "<p><button type='submit'>Sign in</button></p></form>")


CHECK_KEY = "site_check"        # kv: the fingerprint of the code that /site/check drew last, and "passed" after it


def check_page():
    """The practice page of a step that a person does (build plan 04, S6): a code of six letters drawn on a canvas,
    new at each visit, and a field for it. Its text has no code: the page draws it from numbers. Called with LOCK."""
    code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(6))
    kv_set(CHECK_KEY, hashlib.sha256(code.encode()).hexdigest())
    points = ",".join(str(ord(c) - 60) for c in code)
    body = ("<p>Type the letters that you see.</p><canvas id='c' width='300' height='80'></canvas><script>"
            "var g=document.getElementById('c').getContext('2d');g.font='40px serif';"
            f"[{points}].forEach(function(n,i){{g.save();g.translate(20+i*45,55);g.rotate((i%2?1:-1)*0.18);"
            "g.fillText(String.fromCharCode(n+60),0,0);g.restore();});</script>"
            "<form method='post' action='/site/check'><p><input name='code' autocomplete='off'> "
            "<button type='submit'>Check</button></p></form>")
    log("site", "the practice check page drew a new code")
    return site_page("Pilot site: check", body)


def check_step(form):
    """POST /site/check: the code that a person typed. Right once: the page says so, with `checked` yes, and the code
    is spent. Wrong: a new code. Called with LOCK."""
    want, code = kv_get(CHECK_KEY), str(form.get("code") or "").strip().upper()
    if want and want != "passed" and hmac.compare_digest(want, hashlib.sha256(code.encode()).hexdigest()):
        kv_set(CHECK_KEY, "passed")
        log("site", "the practice check page was passed")
        return site_page("Pilot site: check", "<p>Checked: <b id='checked'>yes</b></p>")
    return check_page()


PRACTICE_HOLD = 50              # the most seconds that the practice send keeps its answer back
SITE_KEY = "pilot-site-key"     # the label of the one record of the key that the page /site/key showed last


# The seconds for which the page /site/key shows one key. Each new key is a new registered login, and the hub then
# searches its texts again for it, the large ones too, some of them under LOCK; the route has no caller check
# (it is the practice site's page), so a program that opened it each minute changed the set of logins each minute (the
# security reader of the search before LOCK, 28 November 2026). The key of the window is in the hub's memory only.
PRACTICE_KEY_EVERY = 600
PRACTICE_KEY_SHOWN = {"key": None, "at": 0.0}


def practice_key():
    """The key for the page /site/key: 32 URL-safe characters, new at most once in PRACTICE_KEY_EVERY seconds. The hub
    keeps only the fingerprint of the key that the page shows, as one record with a salt of its own. That salt is never
    the salt of a login, so the fingerprint that a vault registers for a saved copy of the key stays a row of its own.
    The key itself is in the page, and in the hub's memory for its window (PRACTICE_KEY_SHOWN); a window whose record is
    gone (a restore, a removal) ends with it. Within a window every opener of the page sees the same key (the route has
    no caller check), where before each open got its own: it is the practice site's own key and a registered login, so
    the hub's checks refuse a text that carries it as before."""
    with LOCK:                      # the time inside LOCK: an open that waited for it starts no second key
        t0 = now()
        shown = PRACTICE_KEY_SHOWN
        if shown["key"] and 0 <= t0 - shown["at"] < PRACTICE_KEY_EVERY and \
                q1("SELECT 1 FROM secrets WHERE label=?", (SITE_KEY,)):
            return shown["key"]
        key, salt = secrets.token_urlsafe(24), secrets.token_hex(16)
        with login_change("practice key"):
            q("DELETE FROM secrets WHERE label=?", (SITE_KEY,))
            ins("INSERT INTO secrets(label,salt,hash,len,username,tag) VALUES(?,?,?,?,'',?)",
                (SITE_KEY, salt, hashlib.sha256((salt + key).encode()).hexdigest(), len(key), scan_tag_here(key)))
        shown.update(key=key, at=t0)
    return key


def practice_login(user, password):
    """Who signs in to the practice site with this user name and password: None, or (user, login, shown). A user
    name that the owner registered for a practice login takes only the password of that login, as before, and its
    `login` is None: a login that a task made with the same user name never signs in as it. For every other user
    name, `login` is the name of a login that a task made for this site (create_login, save_key): a finished job with
    this user name whose address has the origin of this hub in team.json, never the Host of the call. The password
    must have the fingerprint that the vault registered for the saved value. `shown` is True when that password is
    also the key that the page /site/key showed last. The hub has no password: it compares salted fingerprints, and
    it keeps and logs none."""
    if not (isinstance(user, str) and user and isinstance(password, str)):
        return None

    def right(row):
        try:
            return bool(row) and hmac.compare_digest(hashlib.sha256((row["salt"] + password).encode()).hexdigest(),
                                                     row["hash"])
        except UnicodeError:            # a password that is no text
            return False
    known = q1("SELECT salt, hash FROM secrets WHERE username=? AND username<>''", (user,))
    if known:
        return (user, None, False) if right(known) else None
    host, port = hub_address()
    here = origin(f"http://{host}:{port}") if host else None
    for job in q("SELECT login, url FROM jobs WHERE kind IN ('create','capture') AND ok=1 AND username=? "
                 "ORDER BY id DESC LIMIT 8", (user,)) if here else ():
        if job["login"] and job["url"] and origin(job["url"]) == here and right(q1(
                "SELECT salt, hash FROM secrets WHERE label=? ORDER BY id DESC",
                (fingerprint_label(job["login"], "password"),))):
            last = q1("SELECT salt, hash FROM secrets WHERE label=? ORDER BY id DESC", (SITE_KEY,))
            return user, job["login"], right(last)
    return None


def practice_user(header):
    """practice_login for an Authorization header in the Basic form; else None."""
    m = re.fullmatch(r"Basic ([A-Za-z0-9+/]{1,400}={0,2})", header or "")
    try:
        user, colon, password = base64.b64decode(m.group(1), validate=True).decode().partition(":") if m else ("", "", "")
    except (ValueError, UnicodeError):
        return None
    return practice_login(user, password) if colon else None


# The practice page /site/mfa: a sign-in with an authenticator step, apart from /site/login. It has its own address,
# cookie and records. A synthetic fixture: its seed is public, a code can be used again, and no attempt has a limit.
MFA_SEED = b"12345678901234567890"      # the published test key of RFC 6238, appendix B: the seed of a login for it
MFA_FORM = LOGIN_FORM.replace("/site/login", "/site/mfa")
MFA_CODE_FORM = ("<form method='post' action='/site/mfa'>"
                 "<p><label>Authenticator code <input type='text' name='otp' id='otp' inputmode='numeric' "
                 "autocomplete='one-time-code'></label></p>"
                 "<p><button type='submit'>Verify</button></p></form>")


def mfa_code(at):
    """The authenticator code of the practice page at a time: RFC 6238 with SHA-1, 6 digits and a step of 30 seconds."""
    mac = hmac.new(MFA_SEED, int(at // 30).to_bytes(8, "big"), hashlib.sha1).digest()
    return "%06d" % ((int.from_bytes(mac[mac[-1] & 15:][:4], "big") & 0x7FFFFFFF) % 10 ** 6)


def mfa_state(cookie):
    """The state of this browser's visit to /site/mfa, by its cookie: "code" (the password was right, and the site
    waits for the code), "in" (signed in), "expired" (the test expiry ended it), or None for a cookie without the
    visit. The site keeps one visit, as /site/login keeps one session."""
    token = kv_get("site_mfa_token")
    return kv_get("site_mfa_state") if token and f"pilot_mfa={token}" in (cookie or "") else None


def mfa_page(state, wrong=""):
    """The page of /site/mfa for a state of the visit: the account, the authenticator form or the sign-in form. Only
    the sign-in form has a password field, and only the authenticator form has a field for a code."""
    if state == "in":
        return site_page("Pilot site: authenticator account",
                         f"<p>You are signed in as <b id='user'>{esc(kv_get('site_mfa_user'))}</b> with an "
                         f"authenticator code.</p>"
                         f"<p>Sign-in number: <b id='signin'>{esc(kv_get('site_mfa_count'))}</b></p>"
                         f"<p>The phrase is: <b id='phrase'>{esc(kv_get('site_phrase'))}</b></p>"
                         "<p><a href='/site/mfa/expire'>End this session (test expiry)</a></p>")
    if state == "code":
        return site_page("Pilot site: authenticator code", wrong + MFA_CODE_FORM)
    return site_page("Pilot site: sign in with an authenticator",
                     ("<p>Your session expired. Sign in again.</p>" if state == "expired" else "") + wrong + MFA_FORM)


def mfa_step(cookie, f):
    """A POST to /site/mfa: (the page of a refusal or None, the cookie value of a new visit or None). It is the code
    step only when this browser's visit waits for a code and the form has the field otp; each other request is the
    password step. A right password (practice_login: the hub has no password) starts a new visit that waits for the
    code. A right code is the code of this time, or of the step before or after it; it signs the visit in. The hub
    keeps and logs no code."""
    with LOCK:
        if mfa_state(cookie) == "code" and "otp" in f:
            user, code = kv_get("site_mfa_user"), f["otp"]
            if not (isinstance(code, str) and re.fullmatch(r"[0-9]{6}", code)
                    and any(hmac.compare_digest(code, mfa_code(now() + d)) for d in (-30, 0, 30))):
                log("site", f"the authenticator practice page REFUSED a code for {user}")
                return mfa_page("code", "<p style='color:#b00'>Wrong code.</p>"), None
            count = int(kv_get("site_mfa_count") or 0) + 1
            kv_set("site_mfa_count", count)
            kv_set("site_mfa_state", "in")
            log("site", f"the authenticator practice page signed in {user} with a code (sign-in {count})")
            return None, None
        user = str(f.get("username") or "").strip()
        signed = practice_login(user, f.get("password") or "")
        if not signed:
            log("site", "the authenticator practice page REFUSED a password")
            return mfa_page(None, "<p style='color:#b00'>Wrong login.</p>"), None
        token = secrets.token_hex(16)
        for k, v in (("site_mfa_token", token), ("site_mfa_user", user), ("site_mfa_state", "code")):
            kv_set(k, v)
        log("site", f"the authenticator practice page took the password of {user}" +
            (f" with the made login {signed[1]}" if signed[1] else ""))
        return None, token


# ---------------------------------------------------------------- who is calling

def machine_of(who):
    """The machine of `who` (an agent's name, or "owner") in team.json. "" for an agent with none, or a name that is
    no agent."""
    return "owner" if who == "owner" else agents().get(who, {}).get("machine", "")


def address_of(who):
    """The address a caller must come from to be `who` (an agent's name, or "owner"). "" when not set."""
    return address_of_machine(machine_of(who))


def address_of_machine(machine):
    return (team_read().get("addresses") or {}).get(machine) or ""


def machine_at(address):
    """The first machine of team.json at this address, or None."""
    return next((m for m, ip in (TEAM.get("addresses") or {}).items() if ip == address and m != "owner"), None)


def hub_address():
    hub = TEAM.get("hub")
    if isinstance(hub, dict):
        return address_of_machine(hub.get("machine", "")), int(hub.get("port") or 8765)
    m = re.match(r"https?://([^:/]+)(?::(\d+))?", str(hub or ""))
    return (m.group(1), int(m.group(2) or 8765)) if m and "CHANGE" not in m.group(1) else ("", 8765)


def address_checked():
    """True when this hub tells its agents apart by address: team.json gives at least one agent's machine an
    address. Then a name whose own machine has no address is refused, because the hub cannot tell that caller from
    any other, and one address that names nobody (a shared machine) is not the same as no address that names
    everybody. validate_team gives every machine of a fleet an address, so a fleet is always checked and only a
    team.json that the hub was started with and never validated can reach that refusal. A hub that pins no agent
    at all tells none of them apart by address (the throwaway hubs of selftest.py, and fixtures that pin the owner
    alone) and takes a name as it is given."""
    return any(address_of_machine(a.get("machine", "")) for a in agents().values())


# ---------------------------------------------------------------- which names the hub answers to

# DNS rebinding and cross-site requests (devops task 1.1, 24 October 2026). The hub knows its callers by their address,
# so a web page in a browser on one of those machines is that machine to the address check: under a name of its own
# that points at the hub (a rebinding, which reads every answer), or from another site (a form or an image, which
# writes). So the hub refuses what only a browser sends: a Host that is not one of its own names, an Origin that is not
# its own, and a Sec-Fetch-Site of another site. fleet.py, the apps, the helpers and the MCP clients send the hub's own
# Host and neither of the other two, and nothing changes for them.
LOOPBACK_NAMES = ("127.0.0.1", "localhost", "[::1]")
WILDCARDS = ("", "0.0.0.0", "::")
SAME_SITE = ("same-origin", "none")         # the Sec-Fetch-Site of the hub's own pages, and of an address typed in
HOST_SHOWN, HOSTS_LOGGED = 200, 1000        # a refused Host comes from the caller: what is logged of it, and how often
HOST_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
EXTRA_HOST = re.compile(r"(?:\[[0-9a-f:.]{2,45}\]|" + HOST_NAME.pattern + r"):[0-9]{1,5}")
EXTRA_HOSTS_MAX = 16
TAILNET_NAMES = {"names": ()}               # the hub machine's Tailscale names: at the start, and again at each reload
REFUSED_HOSTS = set()                       # the (source, Host) pairs logged since the start
REFUSED_LOCK = threading.Lock()


TAILSCALE_APP = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"    # a hub on a Mac (verify.py `tailscale`)


def tailnet_status():
    """`tailscale status --json` of the hub machine, parsed: None when the command is absent, fails or takes more than 5
    seconds. Never under LOCK, because of those 5 seconds. None at once on a Founderizer Cloud hub, which has no
    Tailscale: its names come from hub.json, and its servers' from their cloud codes."""
    if cloud_mode():
        return None
    import shutil
    app = TAILSCALE_APP if os.path.exists(TAILSCALE_APP) else "tailscale"
    try:
        done = subprocess.run([shutil.which("tailscale") or app, "status", "--json"], capture_output=True, text=True,
                              timeout=5, stdin=subprocess.DEVNULL)
        status = json.loads(done.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return None
    return status if isinstance(status, dict) else None


def tailnet_names(status=None):
    """The hub machine's own names on the private network: Self.DNSName of `tailscale status --json` without its final
    dot, full and short. () when the command is absent, fails or takes more than 5 seconds: the hub starts without
    them, and the next reload_team asks again."""
    try:
        name = str(((tailnet_status() if status is None else status).get("Self") or {}).get("DNSName") or "") \
            .rstrip(".").lower()
    except (AttributeError, TypeError):
        return ()
    if not HOST_NAME.fullmatch(name):
        return ()
    return tuple(dict.fromkeys((name, name.split(".")[0])))


def tailnet_machines(status):
    """{Tailscale address: name} of every node of a status, the hub machine's own included. The name is the first label
    of the node's MagicDNS name: the name the machine has in Tailscale, which is its name in Fleet too."""
    status = status if isinstance(status, dict) else {}
    peers = status.get("Peer") if isinstance(status.get("Peer"), dict) else {}
    out = {}
    for node in [status.get("Self"), *peers.values()]:
        if isinstance(node, dict) and isinstance(node.get("TailscaleIPs"), list):
            name = str(node.get("DNSName") or "").rstrip(".").split(".")[0].lower()
            out.update((ip, name) for ip in node["TailscaleIPs"] if isinstance(ip, str) and name)
    return out


def learn_tailnet_names():
    """The names again, at a reload. In the background, because a reload runs under LOCK and the command may take 5
    seconds. A lookup that fails keeps the names that the hub has. Returns the thread."""
    def run():
        had = bool(TAILNET_NAMES["names"])
        TAILNET_NAMES["names"] = tailnet_names() or TAILNET_NAMES["names"]
        if not had and TAILNET_NAMES["names"]:
            capp_sync_later()       # the connected apps' socket waited for the hub's name (capp_sync)
    thread = threading.Thread(target=run, name="tailnet-names", daemon=True)
    thread.start()
    return thread


def names_sweep(t0):
    """A hub whose start lookup found no Tailscale names (tailscaled was updating, a race at boot) asks again once a
    minute until it has them. A hub that has them asks again only at a reload."""
    if not TAILNET_NAMES["names"] and t0 - TAILNET_NAMES.get("asked", 0) >= 60:
        TAILNET_NAMES["asked"] = t0
        learn_tailnet_names()


MACHINE_NAMES = {"asked": 0.0, "seen": None, "names": {}, "waits": {}, "origin_at": 0.0}    # the newest status read,
# its names, the waits, and when a rename's note last asked origin
MACHINE_NAMES_EVERY = 600       # seconds between two reads of the machines' names in Tailscale
NAMES_FEATURE = "server_names"  # a server service that takes its new name from the hub (server.py `adopt`)


def machine_names_sweep(t0):
    """Inside LOCK: a machine's name in Fleet is its name in Tailscale, so a machine renamed there is renamed here, by
    itself. Every MACHINE_NAMES_EVERY seconds a thread reads the status outside LOCK (returned, else None); the next
    tick follows it. A pass while an owner's write runs (kit_flying) waits for the next tick: its fetch and
    its commit go after that write."""
    if kit_flying():
        return None
    finish_machine_rename(t0)
    seen, MACHINE_NAMES["seen"] = MACHINE_NAMES["seen"], None
    if seen:
        follow_tailnet_names(seen, t0)
    if t0 - MACHINE_NAMES["asked"] >= MACHINE_NAMES_EVERY:
        MACHINE_NAMES["asked"] = t0
        thread = threading.Thread(target=lambda: MACHINE_NAMES.update(seen=tailnet_status()), name="machine-names",
                                  daemon=True)
        thread.start()
        return thread


def tailnet_rename_wait(machine, new, t0):
    """(why, lasting) when the machine cannot take its Tailscale name now, or None. A lasting reason waits for
    somebody, so the manager hears it; any other passes by itself, and the rename comes at a later read."""
    if not SERVER_NAME.fullmatch(new) or new == "owner":
        return f"{new} is no name a server can have in Fleet: 2 to 31 characters a-z 0-9 -, starting with a letter", True
    if new == DOOR_PIN:
        return (f"{new} is the name under which the central vault keeps the door's pin and grants, so no server can "
                f"have it"), True
    if new in (TEAM.get("addresses") or {}) or q1("SELECT 1 FROM server_keys WHERE server=?", (new,)):
        return f"the fleet has a server named {new}", True
    if central_ok(t0):
        return "the central vault pins each server's vault by its name", False
    if q1("SELECT 1 FROM server_jobs WHERE server=? AND state IN (%s) LIMIT 1" % ",".join("?" * len(JOB_OPEN)),
          (machine, *JOB_OPEN)):
        return "its server has a job open", False
    if q1("SELECT 1 FROM deposits WHERE machine=? AND finished IS NULL UNION ALL "
          "SELECT 1 FROM withdrawals WHERE machine=? AND finished IS NULL LIMIT 1", (machine, machine)):
        return "its vault has a delivery or a withdrawal open", False
    if q1("SELECT 1 FROM server_keys WHERE server=?", (machine,)):
        st = q1("SELECT data, reported FROM server_status WHERE server=?", (machine,))
        if not st or t0 - st["reported"] > MACHINE_STALE or \
                NAMES_FEATURE not in (json.loads(st["data"]).get("features") or []):
            return "its server service is off, or older than a release that takes a new name", False
    return None


# The line of a server named `door` comes again on a count of the reads of Tailscale's names (follow_tailnet_names),
# one each MACHINE_NAMES_EVERY: the first line again after about an hour of them, and a gap that stops growing at
# about 7 days.
DOOR_NAME_START = 3600 // MACHINE_NAMES_EVERY           # 6 reads
DOOR_NAME_MOST = 7 * 86400 // MACHINE_NAMES_EVERY       # 1,008 reads


def door_name_told(named, t0):
    """Inside LOCK, at each read of Tailscale's names (follow_tailnet_names, the reading at t0): a server of team.json
    named `door` (DOOR_PIN), from before the join refused that name (C49). The fleet manager hears what the owner must
    do, across restarts, and hears it again, quiet, while that server stays and no open card of the manager's names
    "the server named door" (told_again; the design of 28 November 2026, "told again", row 11): "door" alone is in
    every card about the door, so only that phrase holds the count. Its vault gets nothing from the central vault
    meanwhile (deposit_machines), so the door's pin and grants stay the door's. named: such a server is in team.json
    now; once none is, the record goes, and a later one is news again."""
    key, subject = "door_name_told", f"the server named {DOOR_PIN}"
    if not named:
        if kv_get(key) is not None:
            kv_set(key, None)
        return
    line = (f"[hub] The server named {DOOR_PIN} has the name under which the central vault keeps the door's pin and "
            f"grants, so the central vault gives its vault nothing and the owner's app does not trust it. It must "
            f"leave Fleet and join again under another name: move its agents to another server, have the owner remove "
            f"it, rename it in Tailscale, and run a new join line on it. Name \"{subject}\" in the card, so that the "
            f"hub sees it.")
    if kv_get(key) and told_record(key, "named") is None:      # a record of before the lines said again: "1"
        door_told_before(key, "named", t0, f"[hub] The server {DOOR_PIN} has the name", t0, DOOR_NAME_START)
    if told_record(key, "named") is None:
        with transaction():
            told_mark(key, "named", t0, t0, start=DOOR_NAME_START)
            event_rows([(manager_name(), "say", None, line, None)], t0)
        return
    writes = {}
    due = told_again(key, "named", t0, lambda since: told_acted([subject, subject.capitalize()], since), t0, writes,
                     start=DOOR_NAME_START, most=DOOR_NAME_MOST)
    told_say(writes, [told_line(due, f'"{subject}"', line, t0)] if due else [], t0)


def follow_tailnet_names(status, t0):
    """Inside LOCK: each machine of team.json whose address has had another name in Tailscale for two reads in a row
    takes that name (rename_machine), unless it must wait (tailnet_rename_wait): a name that one read catches in the
    middle of a rename in Tailscale stays out of Fleet. Each wait is logged once; a lasting one also tells the manager,
    once for each reason, a restart included. The hub's own Host names come from the same status."""
    TAILNET_NAMES["names"] = tailnet_names(status) or TAILNET_NAMES["names"]
    names, before, waits = tailnet_machines(status), MACHINE_NAMES["names"], MACHINE_NAMES["waits"]
    MACHINE_NAMES["names"] = names
    door_name_told(DOOR_PIN in (TEAM.get("addresses") or {}), t0)
    for machine, ip in list((TEAM.get("addresses") or {}).items()):
        new = names.get(ip)
        if machine == "owner" or not new or new == machine:
            waits.pop(machine, None)
            if kv_get(f"name_told:{machine}"):
                kv_set(f"name_told:{machine}", None)
            continue
        if before.get(ip) != new:       # the first read of this name, a restart's first read included
            continue
        if kv_get("machine_rename"):    # a rename that stopped between its commit and its records goes first
            break
        try:
            wait = tailnet_rename_wait(machine, new, t0)
            if wait is None:
                rename_machine(machine, new, t0)
                waits.pop(machine, None)
                kv_set(f"name_told:{machine}", None)
                continue
        except Exception as e:          # a 409 of the configuration ref, or a team.json it would not run: next read
            wait = (str(e)[:300] or type(e).__name__, False)
        if waits.get(machine) != wait[0]:
            waits[machine] = wait[0]
            log("hub", f"server {machine} keeps its name for now, not {new}, its name in Tailscale: {wait[0]}")
        if wait[1] and manager_name() and kv_get(f"name_told:{machine}") != wait[0]:    # once, across restarts
            kv_set(f"name_told:{machine}", wait[0])
            emit(manager_name(), "say", f"[hub] The server {machine} is called {new} in Tailscale, and Fleet cannot "
                                        f"give it that name yet: {wait[0]}.")


def host_value(name, port):
    """The Host header of a client that uses this name and port: in lowercase, an IPv6 address in brackets."""
    name = name.lower()
    return f"[{name}]:{port}" if ":" in name and not name.startswith("[") else f"{name}:{port}"


def allowed_hosts(bound):
    """Every Host value that this hub answers, for the server bound at `bound` (address, port). Each name takes the port
    that the server actually bound: the bound address unless it is a wildcard, the hub machine's address in team.json,
    the hub machine's Tailscale names, and loopback. Then each "host:port" of team.json hub.extra_hosts as it is, for a
    name that none of these gives (a tunnel, a proxy): an install sets it with no release."""
    names = {*LOOPBACK_NAMES, *TAILNET_NAMES["names"], hub_address()[0]}
    if bound[0] not in WILDCARDS:
        names.add(bound[0])
    hosts = {host_value(name, bound[1]) for name in names if name}
    extra = (TEAM.get("hub") or {}).get("extra_hosts") if isinstance(TEAM.get("hub"), dict) else None
    # The rule of validate_team again: a hub may start on a team.json that no check has read (team_problem).
    hosts.update(e.strip().lower() for e in (extra if isinstance(extra, list) else ())
                 if isinstance(e, str) and EXTRA_HOST.fullmatch(e.strip().lower()))
    return hosts


def get_writes(parts):
    """True for a GET route that writes state. Its method never changes, because an older fleet.py must keep working,
    so a browser's cross-site request to one of these is refused instead (Handler.site_allowed). A GET route that
    starts to write belongs here."""
    return (len(parts) == 2 and parts[0] in ("events", "sealed")        # every query, the owner's too; the binding
            or len(parts) == 3 and parts[:2] in (["attachment", "file"], ["google", "file"])     # a one-use link
            or parts in (["site", "logout"], ["site", "mfa", "expire"], ["site", "key"], ["site", "check"],
                         ["site", "blue"], ["site", "orange"], ["site", "price"], ["api", "price"], ["bridge", "out"],
                         ["bridge", "config"], ["ui", "backup"])
            or len(parts) == 4 and parts[:2] == ["helper", "login"]
            or len(parts) == 5 and parts[:2] == ["helper", "trigger"] and parts[4] == "code"
            or len(parts) == 4 and parts[:2] == ["ui", "tasks"] and parts[3] == "desktop")


# ---------------------------------------------------------------- http

class ArtifactError(Exception):
    """A refusal with its HTTP status. The words are `message`, as the hub writes them. A refusal that a person can meet
    gives `code` and `names` instead, and no message: its words are the table's (refusal_words.WORDS) with the names in
    their holes, so the code, the English and the names cannot drift apart (UI-API.md, "A refusal's code and its
    names"). `extra`: more fields of the answer, as a Conflict has them. The fields are `self.extra`, which each route
    that answers an exception writes with refusal_body."""
    def __init__(self, status, message=None, code=None, names=None, extra=None):
        self.status = status
        if message is None:
            message = refusal_words.words(code, names)
            names = refusal_words.shown(names or {}) or None
        if code is not None:
            extra = refusal_words.fields(code, names, extra)
        if extra is not None:
            self.extra = extra
        super().__init__(message)


class Refusal(ArtifactError):
    """An owner command the hub will not carry out, with its HTTP status."""


class TooCostly(Refusal):
    """A file whose search for registered logins would cost more than its bounds (422, CHAT_FILE_TOO_MUCH), or that
    holds a part that the search cannot read (422, zip_pieces), or whose reader meets its own bound (413, ReaderBound):
    a chat app's file, the owner's own through a chat app too, is refused whole, never searched in part
    (inbound_texts_searched); the owner's own upload from his apps is taken (owner_file_checked)."""


class ReaderBound(TooCostly):
    """The 413 of a reader's bound of a file's bytes: CHAT_FILE_UNPACK of what a PDF, an Office file, a PNG or a ZIP
    unpacks, ATTACH_MAX of a file in a ZIP, and the limits of a PDF's drawn text (pdf_drawn_texts). The reader stops
    there, so the hub's memory and time stay bounded. A person's file and an agent's are refused, as before; the owner's
    own file is taken, searched up to the bound, as one whose search costs more (owner_file_checked): until owner API
    1.399 his 10 MB spreadsheet with 100 MB of sheets was refused, with nothing that he could do."""


class Conflict(Refusal):
    """A 409 that tells the app the current value, so it can reload and show the difference."""
    def __init__(self, message=None, code=None, names=None, **extra):
        super().__init__(409, message, code, names, extra)


class KitFault(Refusal):
    """A refusal of commit_kit_file whose cause can pass by itself (its docstring names them): a fetch or a push of
    git that failed or did not answer in time, another write that came first. Its status and words are a Refusal's, so
    a route answers it as before. A writer that comes back by itself catches it before Refusal and tries again, and
    ends a fault that does not pass in its own way: a Mac's setup by its count of readings (mac_setup_fault), a
    delivery at the agent's next call (outputs_sentence); a page's new text waits for the next look, once in 15
    minutes (refresh_knowledge). Any other refusal ends it as before. Before it, a failed push stopped a Mac's
    setup, closed a delivery without its files, and kept a page's new text out for a day (the review of 18 November
    2026)."""


class BlobFault(Refusal):
    """A blob that cannot be written or read now, with its HTTP status: 400 for bytes that are not the blob that their
    name says, 404 for a blob that is not there, 413 for one past BLOB_MAX, 503 for a key or a disk that cannot be used
    now, 500 for a blob that its key does not open."""


class OutputsClosed(Refusal):
    """commit_outputs's refusal of a send of a finished task's folder that the manager removed files of (B-538): it
    never passes, so outputs_sentence says it as a fact and no reader reads "try again"."""


class KitRace(KitFault):
    """The configuration ref was at another commit than the one that a write was made on, when the write moved it
    (kit_ref_move): another write came first. commit_kit_file makes the write again on top of it, three times at most,
    and then answers it as the KitFault 409 of before."""


class KitLater(KitFault):
    """kit_put_back's refusal of a write that holds LOCK while another writer's commits wait for the restore, which the
    minute's look makes with no LOCK: a fault that passes by itself within a minute, and that a count of tries ends
    only when it stays (mac_setup_add, as for any KitFault)."""


def refusal_why(message, why, **extra):
    """A 409 with the words of before and `why`, a list of codes that the app reads in place of the words (owner
    feature hub_shared). It is a Refusal and not a Conflict: a caller that catches Conflict takes it for a team.json
    that moved and tries again (mac_setup_add), and this refusal stays true at each try."""
    refusal = Refusal(409, message)
    refusal.extra = dict(extra, why=list(why))
    return refusal


KNOWLEDGE_CACHE = (None, [])
KNOWLEDGE_BLOBS = {}            # (title, source) of a blob by its object id, or None for one that is not text
KNOWLEDGE_UNREAD = object()     # a blob that KNOWLEDGE_BLOBS does not hold (knowledge_entries)
OWNER_KNOWLEDGE = "knowledge/owner/"
MIB = 1024 * 1024
# (files, bytes of one file, bytes of all files) for each scope: the owner's files can be more and larger
KNOWLEDGE_LIMITS = {"internal": (32, 64 * 1024, 512 * 1024), "owner": (200, MIB, 16 * MIB)}


def knowledge_scope(path):
    """The owner's knowledge is in knowledge/owner/. Every other knowledge file is internal: it stays as it is for the
    agents, and the app's Knowledge page does not list it (a card's badge opens one on the owner's computer,
    read-only: knowledge_internal_read)."""
    return "owner" if path.startswith(OWNER_KNOWLEDGE) else "internal"


def knowledge_heading(text):
    """(title, source) of a knowledge file: its first "# " line and the "Source: " line under it, or None. Each is cut
    where no login can be cut in two (cut_whole): the catalog keeps them for as long as the file has this text
    (KNOWLEDGE_BLOBS), and a login registered after that is masked in them only whole."""
    lines = text.splitlines()
    title = next((cut_whole(line[2:].strip(), 200) for line in lines if line.startswith("# ")), None)
    source = next((cut_whole(line[8:].strip(), 300) for line in lines[:6] if line.startswith("Source: ")), None)
    return title, source


def knowledge_entries():
    """The knowledge catalog: each file of knowledge/ at the hub's HEAD (knowledge_git_entries), where each owner file
    that the hub's store holds (owner_knowledge, R15) is the store's, and the store's other files beside them, in
    path order, under the owner's limits (KNOWLEDGE_LIMITS). An owner file that only the configuration ref holds is a
    file of a hub that has not moved it yet (settle_owner_knowledge), and is read from the ref until it moves. A store
    entry's `commit` is the git blob id of its bytes, which changes with its text, as a commit does for the caches that
    a commit and a path name (CASE_LISTS); its `blob` is the same id. An UnreadCatalog when git or the records cannot be
    read now."""
    global KNOWLEDGE_MERGED
    found = knowledge_git_entries()
    if isinstance(found, UnreadCatalog):
        return found
    try:                                # a process with no records (a tool that reads a checkout) has no store
        rows = read_rows("SELECT path, size, oid, title, source, customer_visible FROM owner_knowledge ORDER BY path") \
            if DB is not None else []
        share_rows = read_rows("SELECT path, anchor FROM owner_knowledge_shares ORDER BY path, anchor") \
            if DB is not None else []
    except sqlite3.Error:
        return UnreadCatalog()
    shares_by_path = {}
    for sr in share_rows:
        shares_by_path.setdefault(sr["path"], []).append(sr["anchor"])
    stored = {r["path"] for r in rows}
    owner, (files, per_file, in_all) = [], KNOWLEDGE_LIMITS["owner"]
    for r in rows:
        if r["title"] is None or r["size"] > per_file:      # not text, or larger than an owner file can be
            continue
        meta = knowledge_visibility_meta(shares_by_path.get(r["path"], ()), r["customer_visible"])
        owner.append(dict(path=r["path"], title=r["title"] or r["path"].rsplit("/", 1)[-1], scope="owner",
                          bytes=r["size"], source=r["source"], commit=r["oid"], blob=r["oid"], **meta))
    owner += [dict(k, **knowledge_visibility_meta((), False))
              for k in found if k["scope"] == "owner" and k["path"] not in stored]
    owner.sort(key=lambda k: k["path"])
    kept, total = [], 0
    for k in owner:
        if len(kept) >= files or total + k["bytes"] > in_all:
            continue
        kept.append(k)
        total += k["bytes"]
    result = sorted([k for k in found if k["scope"] != "owner"] + kept, key=lambda k: k["path"])
    KNOWLEDGE_MERGED = (CFG.get("artifact_repo", CODE_DIR), result)
    return result


KNOWLEDGE_MERGED = (None, [])   # (the repository, the catalog) of the last knowledge_entries that could read both


def knowledge_git_entries():
    """The git part of the knowledge catalog (knowledge_entries) at the hub's HEAD: bounded regular Markdown blobs only, with their scope and without
    their text (GET /ui/knowledge gives one file's text: an owner file, and to the owner's computer an internal one
    too). No working-tree reads or vault access. `blob` is the
    git object of the file's text, which says whether its summary is for this text (knowledge_index); the owner's
    apps do not get it (knowledge_public).

    A read that fails (git, or its 5 seconds) gives an UnreadCatalog: empty, as before, for each caller to which a
    failed read and no file are the same (a look that tries again), and told apart where an empty list would tell an
    agent or the owner that the file it needs is not there (knowledge_usable, the room check of t_write_knowledge,
    t_summarize_knowledge, the owner's list and read: knowledge_shown, phone_knowledge). The hub's output names the
    fault, with no path or words of git's: a read that keeps failing is seen there, and no agent is told that the fleet
    has no file."""
    global KNOWLEDGE_CACHE
    repo = CFG.get("artifact_repo", CODE_DIR)
    def git(*args):
        return subprocess.run([*GIT_PLAIN, "-C", repo, *args], check=True, capture_output=True, timeout=5,
                              env=git_who_env()).stdout
    try:
        commit = head_commit(repo) or git("rev-parse", "HEAD").decode("ascii").strip()      # no process, mostly
        key, cached = (repo, commit), KNOWLEDGE_CACHE       # one read: another reader can store its own meanwhile
        if cached[0] == key:
            KNOWLEDGE_UNREAD_SAID[0] = False
            return cached[1]
        result, counts, totals = [], {}, {}
        for item in git("ls-tree", "-r", "-l", "-z", commit, "--", "knowledge/").split(b"\0"):
            if not item:
                continue
            meta, path_bytes = item.split(b"\t", 1)
            mode, kind, oid, size = meta.decode("ascii").split()
            try:
                path = path_bytes.decode("utf-8")
            except UnicodeError:            # a name that no hub write makes: only this one stays out, as for text
                continue
            if mode not in ("100644", "100755") or kind != "blob" or not path.endswith(".md") or not path.startswith("knowledge/"):
                continue
            if CONTROL.search(path) or any(part in ("", ".", "..") for part in path.split("/")):
                continue
            scope, size = knowledge_scope(path), int(size)
            files, per_file, in_all = KNOWLEDGE_LIMITS[scope]
            if counts.get(scope, 0) >= files or size > per_file or totals.get(scope, 0) + size > in_all:
                continue
            # One read of the dict: a search and a start (kit_reads_ahead) read the catalog outside LOCK while another
            # read can clear it, and a key that was there at a test was gone at the read after it.
            heading = KNOWLEDGE_BLOBS.get(oid, KNOWLEDGE_UNREAD)
            if heading is KNOWLEDGE_UNREAD:
                if len(KNOWLEDGE_BLOBS) > 4096:
                    KNOWLEDGE_BLOBS.clear()
                try:
                    text = git("cat-file", "blob", oid).decode("utf-8")
                    heading = None if "\0" in text else knowledge_heading(text)
                except UnicodeError:
                    heading = None                      # not text: only this file stays out
                KNOWLEDGE_BLOBS[oid] = heading
            if heading is None:
                continue
            title, source = heading
            result.append(dict(path=path, title=title or path.rsplit("/", 1)[-1], scope=scope, bytes=size, source=source,
                               commit=commit, blob=oid))
            counts[scope], totals[scope] = counts.get(scope, 0) + 1, totals.get(scope, 0) + size
        KNOWLEDGE_CACHE = (key, result)
        KNOWLEDGE_UNREAD_SAID[0] = False
        return result
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as e:
        # print and not log(): a start reads the catalog inside admit_task's transaction. One line when the reads
        # begin to fail, and none for each read after it (the app's state read and each start read it); an output
        # that is closed changes no answer.
        if not KNOWLEDGE_UNREAD_SAID[0]:
            KNOWLEDGE_UNREAD_SAID[0] = True
            try:
                print(f"hub: the knowledge catalog cannot be read now ({type(e).__name__})", flush=True)
            except (OSError, ValueError):
                pass
        return UnreadCatalog()


KNOWLEDGE_UNREAD_SAID = [False]        # the hub's output named the fault of the reads now failing


class UnreadCatalog(list):
    """The knowledge catalog of a read that failed: an empty list, so that the callers to which that and no file are
    the same need no change, and a type of its own for those that must say "cannot be read now" (knowledge_entries)."""


class KnowledgeUnread(ToolError):
    """The knowledge files cannot be read now. A tool's answer is these words, so that the agent calls it again and
    does not go on as if the file were not there; the start's list says it in its own line (knowledge_start_text).
    done: what the call did not do, for a call that writes."""
    def __init__(self, tool, done=""):
        super().__init__(f"The knowledge files cannot be read now.{' ' + done if done else ''} Call {tool} again, and "
                         f"if it fails again, say so in your result or your reply.")


def knowledge_public(entry):
    """One catalog entry as the owner API gives it: {path, title, scope, bytes, source, commit}, without its blob."""
    return {k: v for k, v in entry.items() if k != "blob"}


def knowledge_shown():
    """The catalog that the owner's apps list (GET /ui/state `knowledge`): knowledge_entries, or, while its read fails
    (an UnreadCatalog), the catalog that this hub read last, so that the Knowledge page keeps the owner's files and
    never says that there is none; None when the hub has read none since its start, and the state then has no
    `knowledge`. A file of that list that cannot be read now is phone_knowledge's 503."""
    catalog = knowledge_entries()
    if not isinstance(catalog, UnreadCatalog):
        return catalog
    key, (repo, last) = KNOWLEDGE_CACHE[0], KNOWLEDGE_MERGED    # one read each: another reader can store meanwhile
    here = CFG.get("artifact_repo", CODE_DIR)
    return last if key and key[0] == here and repo == here else None


def owner_catalog():
    """The owner's files of the knowledge catalog, for an owner's write that checks its room or a file's name against
    them: 503 knowledge_unread while the catalog cannot be read now (an UnreadCatalog), so that no room check passes
    against no file."""
    catalog = knowledge_entries()
    if isinstance(catalog, UnreadCatalog):
        raise Refusal(503, code="knowledge_unread")
    return [k for k in catalog if k["scope"] == "owner"]


def owner_file_unread(path):
    """For an owner's write to an owner file whose bytes git_blob did not give, which it gives for a read that failed as
    for no file: 503 knowledge_unread while the catalog cannot be read now or lists the file, as team_owner_file tells
    the two apart. The caller's own answer follows for a file that the catalog, read now, does not have."""
    if any(k["path"] == path for k in owner_catalog()):
        raise Refusal(503, code="knowledge_unread")


# ---------------------------------------------------------------- the owner's knowledge files in the hub's store (R15)
# The owner's knowledge files were on the configuration ref, which each machine's checkout and the hub's git service
# held whole, history included (SECURITY.md, "Who can read the owner's knowledge files"). Now the hub keeps each one as
# a row of owner_knowledge and a sealed blob (blob_put), and the configuration ref holds none: commit_kit_file stores a
# write of one (commit_kit_file's owner part, owner_store_write), and git_blob, kit_file and kit_files read it from the
# store, so every writer and reader of before goes through it unchanged. An agent reads one only through the hub
# (read_knowledge, search_knowledge), which asks knowledge_usable first. A file that the ref still holds and the store
# does not (a hub before its first start of R15) is read from the ref until settle_owner_knowledge moves it.
OWNER_RESTORED = ".restore-knowledge.json"      # beside the records: a restore's owner files (bundle_staged)
OWNER_SEED = OWNER_KNOWLEDGE + ".gitkeep"       # publish.SEEDED: the empty file that keeps the folder in a new fleet
OWNER_MOVE_MESSAGE = "Hub moved the owner's knowledge files off the configuration ref"


class OwnerFileUnread(KitUnread):
    """An owner's knowledge file that the store holds and cannot read now (its blob, or the records)."""


def owner_store_path(path):
    """True for a path of the owner's knowledge files, which the hub's store keeps (R15)."""
    return isinstance(path, str) and path.startswith(OWNER_KNOWLEDGE)


def git_blob_id(data):
    """The git blob id (SHA-1) of `data`: what `git hash-object` gives, so that a file's id stays the one that it had
    on the configuration ref (its summary, a session's seen mark)."""
    return hashlib.sha1(b"blob %d\0" % len(data) + bytes(data)).hexdigest()


def owner_knowledge_bytes(path):
    """The bytes of the owner's knowledge file `path` in the store, or None when the store holds no such file. An
    OwnerFileUnread when it holds one that cannot be read now."""
    if SNAP.conn is None and DB is None:    # a process with no records (a tool that reads a checkout) has no store,
        return None                         # as knowledge_entries: its catalog's files are the ref's
    try:
        row = read_row("SELECT sha256 FROM owner_knowledge WHERE path=?", (path,))
    except sqlite3.Error:
        raise OwnerFileUnread(path) from None
    if row is None:
        return None
    try:
        return blob_bytes(row["sha256"])
    except BlobFault:
        raise OwnerFileUnread(path) from None


def owner_store_heading(data):
    """(title, source) of a row of owner_knowledge: knowledge_heading's, with "" for a text that has no title line,
    and (None, None) for bytes that are no text, which the catalog does not list (knowledge_git_entries)."""
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeError:
        return None, None
    if "\0" in text:
        return None, None
    title, source = knowledge_heading(text)
    return title or "", source


def owner_store_rows(writes, by, t0):
    """Inside the caller's transaction: the rows of the owner's knowledge files of `writes` ({path: bytes, or None for a
    removal}), whose blobs are stored already (blob_put). The blobs that no longer belong to the file come back, for
    blob_drop after the commit. The search index's text of each file that changes or goes leaves in this same write
    (knowledge_fts_drop), with every word of it: the records keep no copy of a text that the store let go."""
    in_transaction("owner_store_rows")
    left, changed = [], []
    for path, data in sorted(writes.items()):
        old = DB.execute("SELECT sha256 FROM owner_knowledge WHERE path=?", (path,)).fetchone()
        if data is None:
            changed.append(path)
            DB.execute("DELETE FROM owner_knowledge_shares WHERE path=?", (path,))
            if old is not None:
                DB.execute("DELETE FROM owner_knowledge WHERE path=?", (path,))
                left.append(old["sha256"])
            continue
        sha = hashlib.sha256(data).hexdigest()
        if old is not None and old["sha256"] == sha:
            continue
        changed.append(path)
        title, source = owner_store_heading(data)
        if old is None:
            DB.execute("INSERT INTO owner_knowledge(path, sha256, size, oid, title, source, revision, updated_at, by) "
                       "VALUES(?,?,?,?,?,?,1,?,?)", (path, sha, len(data), git_blob_id(data), title, source, t0, by))
        else:
            DB.execute("UPDATE owner_knowledge SET sha256=?, size=?, oid=?, title=?, source=?, revision=revision+1, "
                       "updated_at=?, by=? WHERE path=?",
                       (sha, len(data), git_blob_id(data), title, source, t0, by, path))
            left.append(old["sha256"])
    knowledge_fts_drop(changed)
    return left


def owner_store_write(writes, by):
    """The rows of `writes` (owner_store_rows) in one transaction, then the blobs that no row names any more go at once
    (blob_drop): a changed or deleted text is not kept. The blobs are stored before."""
    with transaction():
        left = owner_store_rows(writes, by, now())
    if left:
        blob_drop(left)


def owner_ref_files(rev):
    """{path: git blob id} of the owner's knowledge files that the configuration ref holds at `rev` (regular files of
    knowledge/owner/): {} for none; None when git gives no answer now."""
    if not rev:
        return None
    code, out, _ = git_kit("ls-tree", "-r", "-z", rev, "--", OWNER_KNOWLEDGE)
    if code != 0:
        return None
    files = {}
    for entry in out.split("\0"):
        meta, _, path = entry.partition("\t")
        parts = meta.split()
        if len(parts) == 3 and parts[0] in ("100644", "100755") and parts[1] == "blob" and owner_store_path(path):
            files[path] = parts[2]
    return dict(sorted(files.items()))


def owner_ref_seen(files):
    """Inside the caller's transaction (a savepoint of it, write_tx), or alone: each (path, git blob id) of `files` is
    a text of the ref that the hub took in or took off (owner_knowledge_ref)."""
    rows = [(path, oid) for path, oid in files.items() if isinstance(oid, str)]
    if not rows:
        return
    with transaction():
        DB.executemany("INSERT OR IGNORE INTO owner_knowledge_ref(path, oid) VALUES(?,?)", rows)


def owner_restored(taken):
    """A restore's owner files, which bundle_staged left beside the records ({path: {sha256, bytes}}), become the
    store's whole when this start took that restore's records (`taken`): a file that the copy does not hold leaves the
    store. A blob that the restore did not leave is not taken. Then the list goes, also when the start did not take the
    records (take_restore refused them): it is of no records that run. At the start only (settle_owner_knowledge)."""
    marker = CFG["db_path"] + OWNER_RESTORED if CFG.get("db_path") else None
    if not marker or not os.path.exists(marker):
        return
    if not taken:
        with contextlib.suppress(OSError):
            os.remove(marker)
        return
    try:
        with open(marker, encoding="utf-8") as f:
            listed = json.load(f)
    except (OSError, ValueError):
        listed = None
    if isinstance(listed, dict):
        writes = {}
        for path, says in listed.items():
            sha = says.get("sha256") if isinstance(says, dict) else None
            if not (owner_store_path(path) and CONFIG_FILES.match(path) and isinstance(sha, str) and
                    BLOB_SHA.fullmatch(sha)):
                continue
            try:
                writes[path] = blob_bytes(sha)
            except BlobFault:
                print(f"WARNING: the copy's owner file {path} is not in the hub's store; it is not restored.",
                      flush=True)
        with transaction():
            gone = [r["path"] for r in DB.execute("SELECT path FROM owner_knowledge").fetchall()
                    if r["path"] not in writes]
            left = owner_store_rows({**writes, **{path: None for path in gone}}, "owner", now())
        if left:
            blob_drop(left)
    with contextlib.suppress(OSError):
        os.remove(marker)


def settle_owner_knowledge(start=True, restored=False):
    """At the hub's start, before the timers and the server (after settle_kit_push), and at each look of the knowledge
    pages after it (start False): at the start a restore's owner files first (owner_restored: a restore staged them for
    the records that this start took, `restored`), and the search index's text of each owner file that the store does
    not hold goes (knowledge_fts_reconcile), then each owner's knowledge file that the
    configuration ref still holds moves into the store (the store's own text wins over the ref's for a file that it
    holds already) and leaves the ref, in one commit. A file whose name no hub write makes stays on the ref, and the
    hub's output names how many. A text of the ref that the hub took in or took off before (owner_knowledge_ref: the
    revert of an undo, an older hub's restore) is only taken off again: it never takes the place of the store's text,
    and never brings back a file that the owner deleted. A step that fails is tried again at the next look; until then a
    file that only the ref holds is read from the ref. It raises nothing."""
    try:
        if start:
            owner_restored(restored)
            texts_taken()
    except Exception:
        print_fault()
    if start:
        knowledge_fts_reconcile()
    try:
        with kit_lock():
            rev = kit_revision(fresh=True)
            # the empty knowledge/owner/.gitkeep that each fleet's first commit holds (publish.SEEDED) is no owner
            # file: it stays, and no warning names it at each look (the R15 second reader's L1)
            on_ref = {path: oid for path, oid in (owner_ref_files(rev) or {}).items() if path != OWNER_SEED}
            if not on_ref:
                return
            movable = [path for path in on_ref if CONFIG_FILES.match(path)]
            if len(movable) < len(on_ref):
                print(f"WARNING: {len(on_ref) - len(movable)} file(s) of {OWNER_KNOWLEDGE} on the configuration ref "
                      f"have a name that no hub write makes, so they stay there.", flush=True)
            if not movable:
                return
            seen = {(r["path"], r["oid"]) for r in read_rows("SELECT path, oid FROM owner_knowledge_ref")}
            fresh = [path for path in movable if (path, on_ref[path]) not in seen]
            read = kit_batch(kit_dir(), rev, fresh) if fresh else {}
            if fresh and not read:
                return              # git gives no answer now: the next look tries again
            writes = {}
            for path in movable:
                held = owner_knowledge_bytes(path)
                if held is not None:            # the store's own text wins over each text of the ref
                    writes[path] = held
                elif path in fresh and read.get(path, (None, None))[1] is not None:
                    writes[path] = read[path][1]    # a text of the ref that the hub never had: it moves
                else:
                    writes[path] = None             # a text that the hub had and the owner deleted: it only goes
            if not writes:
                return
            first = sorted(writes)[0]
            commit = commit_kit_file(first, writes.pop(first), OWNER_MOVE_MESSAGE, more=writes or None)
            log("hub", f"moved {len(writes) + 1} owner knowledge file(s) off the configuration ref in {commit[:12]}")
    except Refusal as e:
        print(f"WARNING: the hub could not move the owner's knowledge files off the configuration ref yet: {e}. It "
              f"tries again in 15 minutes.", flush=True)
    except Exception:
        print_fault()


# ---------------------------------------------------------------- a key in an owner knowledge file (owner_knowledge)
# Agents read the owner's knowledge files, so a key in one reaches each agent's machine. The hub holds every writer of
# them (the apps' Add file, a drop, Add URL, Keep as knowledge, the owner's MCP save_knowledge, the manager's team plan)
# to the apps' own rule, FleetCore's KeyInText (app/Sources/FleetCore/KeyInText.swift), as the Windows port
# (app/windows/Founderizer.Core/KeyInText.cs) reads it: in UTF-16 units, with ICU's word boundary and Apple's whitespace.
# test_knowledge.py holds it to each example of app/vectors/key-in-text.json, which the Swift code writes. It is a
# guard, not a filter: the owner's "Keep it" in their app sends the SHA-256 of each part that they kept (key_kept).
KEY_SHAPE_PATTERNS = (
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:[\s\S]{0,20000}?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?",
    r"\bsk-(?:ant-[a-z0-9]+-|proj-|svcacct-|admin-|or-v1-)?[A-Za-z0-9_-]{20,}",
    r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}", r"\bwhsec_[A-Za-z0-9]{20,}",
    r"\bgh[pousr]_[A-Za-z0-9]{30,}", r"\bgithub_pat_[A-Za-z0-9_]{40,}", r"\bglpat-[A-Za-z0-9_-]{20,}",
    r"\bxox[abposr]-[A-Za-z0-9-]{10,}", r"\bxapp-[A-Za-z0-9-]{10,}",
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", r"\bAIza[0-9A-Za-z_-]{35}",
    r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
    r"\b(?:hf|gsk|r8|npm|xai|pplx|tvly|lin_api|shpat|shpss|dop_v1)_[A-Za-z0-9_-]{20,}",
    r"\b(?:xai|pplx)-[A-Za-z0-9]{30,}",
    r"\beyJ[A-Za-z0-9_-]{8,4096}\.eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}",
)
# The literal start of each shape that begins with \b, which every find of it begins with (test_knowledge holds each
# shape to it): key_shape_finds asks ICU's boundary there BEFORE it runs the rest of the shape, as ICU does, so a text
# of many starts whose boundary fails ("ask-" * 40000) costs one pass and not one pass of its tail for each start (the
# Door area's read of 25 November 2026: 5.8 s for 160 KB, minutes for 1 MiB). The start of every such shape is an ASCII
# letter, so a start after an ASCII letter, digit or "_" has no boundary for ICU either: the look-behind leaves out only
# starts that key_boundary refuses. Only the private key's header begins without one.
KEY_SHAPE_HEADS = (None, "sk-", "(?:sk|rk)_", "whsec_", "gh[pousr]_", "github_pat_", "glpat-", "xox[abposr]-", "xapp-",
                   "(?:AKIA|ASIA)", "AIza", r"SG\.", "(?:hf|gsk|r8|npm|xai|pplx|tvly|lin_api|shpat|shpss|dop_v1)_",
                   "(?:xai|pplx)-", "eyJ")
# The one shape whose try can fail after a long run, and whose run tells for each later start inside it: eyJ R\.eyJ R\.R
# with R = [A-Za-z0-9_-]{8,4096}, which holds no ".". A try at s ends its first R where the run that begins at s ends,
# when that run has at most KEY_TOKEN_PART letters after "eyJ" (a shorter R is followed by a letter of R, never by "."),
# and so does each later start inside that run, with a shorter R and the same rest: when the try at s fails, each of
# them fails, and the next try starts after the run (" " + "eyJ-" * 10000: 0.44 s for 40 KB before, one pass now). A
# longer run fails at s for its first part's length, and a start in its last KEY_TOKEN_PART + 3 units can still match,
# so the walk goes on there (key_shape_finds_by_start).
KEY_SHAPE_RUN = re.compile(r"[A-Za-z0-9_-]*")
KEY_TOKEN_PART = 4096           # the most letters of each part of the signed token (its pattern's {8,4096})
# The private key's shape (the first of KEY_SHAPE_PATTERNS, which test_knowledge holds equal to these parts): its
# header, then the first END line that begins at most KEY_PRIVATE_MOST units after it, if one does. key_private_finds
# finds every END line once and takes the first after each header (bisect), so a text of many headers with no END line
# costs one pass, and not 20,000 units for each header (the coordinator's M6 of 25 November 2026: 22.9 s for 1 MiB).
KEY_PRIVATE_HEAD = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
KEY_PRIVATE_END = re.compile(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")
KEY_PRIVATE_ENDS = re.compile(r"(?=-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)")
KEY_PRIVATE_MOST = 20000
KEY_SHAPES = tuple((re.compile(p[2 if p.startswith(r"\b") else 0:-2 if p.endswith(r"\b") else None]),
                    p.startswith(r"\b"), p.endswith(r"\b"),
                    re.compile(f"(?<![A-Za-z0-9_])(?={h})") if h else None, h == "eyJ")
                   for p, h in zip(KEY_SHAPE_PATTERNS, KEY_SHAPE_HEADS, strict=True))
KEY_RUN = re.compile(r"[A-Za-z0-9+/=_-]{32,4096}")
KEY_KEPT_MOST = 30000       # SHA-256s of key_kept: a list of mixed-case IDs can have tens of thousands of parts
KEY_ASTRAL = re.compile("[\U00010000-\U0010FFFF]")
# Apple's CharacterSet.whitespacesAndNewlines, MEASURED on the Mac that writes app/vectors/key-in-text.json ("tables"
# "breaks"; test_knowledge holds the two equal), and half of a UTF-16 pair: where the word that holds a run begins
KEY_BREAK_RANGES = ((0x0009, 0x000d), (0x0020, 0x0020), (0x0085, 0x0085), (0x00a0, 0x00a0), (0x1680, 0x1680),
                    (0x2000, 0x200b), (0x2028, 0x2029), (0x202f, 0x202f), (0x205f, 0x205f), (0x3000, 0x3000))
KEY_BREAK = re.compile("[" + "".join(re.escape(chr(a)) + ("-" + re.escape(chr(b)) if b > a else "")
                                     for a, b in KEY_BREAK_RANGES) + "\ud800-\udfff]")
# ICU's \w, the set that its \b reads, as ranges of scalars MEASURED on the same Mac ("tables" "word"; the shared spec
# of 28 November 2026, S3): key_word reads this table only, in place of this Python's Unicode categories, so a letter
# newer than this Python, and Apple's private-use letters, are word characters here exactly when they are on the Mac
KEY_WORD_RANGES = (
    (0x0030, 0x0039), (0x0041, 0x005a), (0x005f, 0x005f), (0x0061, 0x007a), (0x00aa, 0x00aa), (0x00b5, 0x00b5),
    (0x00ba, 0x00ba), (0x00c0, 0x00d6), (0x00d8, 0x00f6), (0x00f8, 0x02c1), (0x02c6, 0x02d1), (0x02e0, 0x02e4),
    (0x02ec, 0x02ec), (0x02ee, 0x02ee), (0x0300, 0x0374), (0x0376, 0x0377), (0x037a, 0x037d), (0x037f, 0x037f),
    (0x0386, 0x0386), (0x0388, 0x038a), (0x038c, 0x038c), (0x038e, 0x03a1), (0x03a3, 0x03f5), (0x03f7, 0x0481),
    (0x0483, 0x052f), (0x0531, 0x0556), (0x0559, 0x0559), (0x0560, 0x0588), (0x0591, 0x05bd), (0x05bf, 0x05bf),
    (0x05c1, 0x05c2), (0x05c4, 0x05c5), (0x05c7, 0x05c7), (0x05d0, 0x05ea), (0x05ef, 0x05f2), (0x0610, 0x061a),
    (0x0620, 0x0669), (0x066e, 0x06d3), (0x06d5, 0x06dc), (0x06df, 0x06e8), (0x06ea, 0x06fc), (0x06ff, 0x06ff),
    (0x0710, 0x074a), (0x074d, 0x07b1), (0x07c0, 0x07f5), (0x07fa, 0x07fa), (0x07fd, 0x07fd), (0x0800, 0x082d),
    (0x0840, 0x085b), (0x0860, 0x086a), (0x0870, 0x0887), (0x0889, 0x088f), (0x0897, 0x08e1), (0x08e3, 0x0963),
    (0x0966, 0x096f), (0x0971, 0x0983), (0x0985, 0x098c), (0x098f, 0x0990), (0x0993, 0x09a8), (0x09aa, 0x09b0),
    (0x09b2, 0x09b2), (0x09b6, 0x09b9), (0x09bc, 0x09c4), (0x09c7, 0x09c8), (0x09cb, 0x09ce), (0x09d7, 0x09d7),
    (0x09dc, 0x09dd), (0x09df, 0x09e3), (0x09e6, 0x09f1), (0x09fc, 0x09fc), (0x09fe, 0x09fe), (0x0a01, 0x0a03),
    (0x0a05, 0x0a0a), (0x0a0f, 0x0a10), (0x0a13, 0x0a28), (0x0a2a, 0x0a30), (0x0a32, 0x0a33), (0x0a35, 0x0a36),
    (0x0a38, 0x0a39), (0x0a3c, 0x0a3c), (0x0a3e, 0x0a42), (0x0a47, 0x0a48), (0x0a4b, 0x0a4d), (0x0a51, 0x0a51),
    (0x0a59, 0x0a5c), (0x0a5e, 0x0a5e), (0x0a66, 0x0a75), (0x0a81, 0x0a83), (0x0a85, 0x0a8d), (0x0a8f, 0x0a91),
    (0x0a93, 0x0aa8), (0x0aaa, 0x0ab0), (0x0ab2, 0x0ab3), (0x0ab5, 0x0ab9), (0x0abc, 0x0ac5), (0x0ac7, 0x0ac9),
    (0x0acb, 0x0acd), (0x0ad0, 0x0ad0), (0x0ae0, 0x0ae3), (0x0ae6, 0x0aef), (0x0af9, 0x0aff), (0x0b01, 0x0b03),
    (0x0b05, 0x0b0c), (0x0b0f, 0x0b10), (0x0b13, 0x0b28), (0x0b2a, 0x0b30), (0x0b32, 0x0b33), (0x0b35, 0x0b39),
    (0x0b3c, 0x0b44), (0x0b47, 0x0b48), (0x0b4b, 0x0b4d), (0x0b55, 0x0b57), (0x0b5c, 0x0b5d), (0x0b5f, 0x0b63),
    (0x0b66, 0x0b6f), (0x0b71, 0x0b71), (0x0b82, 0x0b83), (0x0b85, 0x0b8a), (0x0b8e, 0x0b90), (0x0b92, 0x0b95),
    (0x0b99, 0x0b9a), (0x0b9c, 0x0b9c), (0x0b9e, 0x0b9f), (0x0ba3, 0x0ba4), (0x0ba8, 0x0baa), (0x0bae, 0x0bb9),
    (0x0bbe, 0x0bc2), (0x0bc6, 0x0bc8), (0x0bca, 0x0bcd), (0x0bd0, 0x0bd0), (0x0bd7, 0x0bd7), (0x0be6, 0x0bef),
    (0x0c00, 0x0c0c), (0x0c0e, 0x0c10), (0x0c12, 0x0c28), (0x0c2a, 0x0c39), (0x0c3c, 0x0c44), (0x0c46, 0x0c48),
    (0x0c4a, 0x0c4d), (0x0c55, 0x0c56), (0x0c58, 0x0c5a), (0x0c5c, 0x0c5d), (0x0c60, 0x0c63), (0x0c66, 0x0c6f),
    (0x0c80, 0x0c83), (0x0c85, 0x0c8c), (0x0c8e, 0x0c90), (0x0c92, 0x0ca8), (0x0caa, 0x0cb3), (0x0cb5, 0x0cb9),
    (0x0cbc, 0x0cc4), (0x0cc6, 0x0cc8), (0x0cca, 0x0ccd), (0x0cd5, 0x0cd6), (0x0cdc, 0x0cde), (0x0ce0, 0x0ce3),
    (0x0ce6, 0x0cef), (0x0cf1, 0x0cf3), (0x0d00, 0x0d0c), (0x0d0e, 0x0d10), (0x0d12, 0x0d44), (0x0d46, 0x0d48),
    (0x0d4a, 0x0d4e), (0x0d54, 0x0d57), (0x0d5f, 0x0d63), (0x0d66, 0x0d6f), (0x0d7a, 0x0d7f), (0x0d81, 0x0d83),
    (0x0d85, 0x0d96), (0x0d9a, 0x0db1), (0x0db3, 0x0dbb), (0x0dbd, 0x0dbd), (0x0dc0, 0x0dc6), (0x0dca, 0x0dca),
    (0x0dcf, 0x0dd4), (0x0dd6, 0x0dd6), (0x0dd8, 0x0ddf), (0x0de6, 0x0def), (0x0df2, 0x0df3), (0x0e01, 0x0e3a),
    (0x0e40, 0x0e4e), (0x0e50, 0x0e59), (0x0e81, 0x0e82), (0x0e84, 0x0e84), (0x0e86, 0x0e8a), (0x0e8c, 0x0ea3),
    (0x0ea5, 0x0ea5), (0x0ea7, 0x0ebd), (0x0ec0, 0x0ec4), (0x0ec6, 0x0ec6), (0x0ec8, 0x0ece), (0x0ed0, 0x0ed9),
    (0x0edc, 0x0edf), (0x0f00, 0x0f00), (0x0f18, 0x0f19), (0x0f20, 0x0f29), (0x0f35, 0x0f35), (0x0f37, 0x0f37),
    (0x0f39, 0x0f39), (0x0f3e, 0x0f47), (0x0f49, 0x0f6c), (0x0f71, 0x0f84), (0x0f86, 0x0f97), (0x0f99, 0x0fbc),
    (0x0fc6, 0x0fc6), (0x1000, 0x1049), (0x1050, 0x109d), (0x10a0, 0x10c5), (0x10c7, 0x10c7), (0x10cd, 0x10cd),
    (0x10d0, 0x10fa), (0x10fc, 0x1248), (0x124a, 0x124d), (0x1250, 0x1256), (0x1258, 0x1258), (0x125a, 0x125d),
    (0x1260, 0x1288), (0x128a, 0x128d), (0x1290, 0x12b0), (0x12b2, 0x12b5), (0x12b8, 0x12be), (0x12c0, 0x12c0),
    (0x12c2, 0x12c5), (0x12c8, 0x12d6), (0x12d8, 0x1310), (0x1312, 0x1315), (0x1318, 0x135a), (0x135d, 0x135f),
    (0x1380, 0x138f), (0x13a0, 0x13f5), (0x13f8, 0x13fd), (0x1401, 0x166c), (0x166f, 0x167f), (0x1681, 0x169a),
    (0x16a0, 0x16ea), (0x16ee, 0x16f8), (0x1700, 0x1715), (0x171f, 0x1734), (0x1740, 0x1753), (0x1760, 0x176c),
    (0x176e, 0x1770), (0x1772, 0x1773), (0x1780, 0x17d3), (0x17d7, 0x17d7), (0x17dc, 0x17dd), (0x17e0, 0x17e9),
    (0x180b, 0x180d), (0x180f, 0x1819), (0x1820, 0x1878), (0x1880, 0x18aa), (0x18b0, 0x18f5), (0x1900, 0x191e),
    (0x1920, 0x192b), (0x1930, 0x193b), (0x1946, 0x196d), (0x1970, 0x1974), (0x1980, 0x19ab), (0x19b0, 0x19c9),
    (0x19d0, 0x19d9), (0x1a00, 0x1a1b), (0x1a20, 0x1a5e), (0x1a60, 0x1a7c), (0x1a7f, 0x1a89), (0x1a90, 0x1a99),
    (0x1aa7, 0x1aa7), (0x1ab0, 0x1add), (0x1ae0, 0x1aeb), (0x1b00, 0x1b4c), (0x1b50, 0x1b59), (0x1b6b, 0x1b73),
    (0x1b80, 0x1bf3), (0x1c00, 0x1c37), (0x1c40, 0x1c49), (0x1c4d, 0x1c7d), (0x1c80, 0x1c8a), (0x1c90, 0x1cba),
    (0x1cbd, 0x1cbf), (0x1cd0, 0x1cd2), (0x1cd4, 0x1cfa), (0x1d00, 0x1f15), (0x1f18, 0x1f1d), (0x1f20, 0x1f45),
    (0x1f48, 0x1f4d), (0x1f50, 0x1f57), (0x1f59, 0x1f59), (0x1f5b, 0x1f5b), (0x1f5d, 0x1f5d), (0x1f5f, 0x1f7d),
    (0x1f80, 0x1fb4), (0x1fb6, 0x1fbc), (0x1fbe, 0x1fbe), (0x1fc2, 0x1fc4), (0x1fc6, 0x1fcc), (0x1fd0, 0x1fd3),
    (0x1fd6, 0x1fdb), (0x1fe0, 0x1fec), (0x1ff2, 0x1ff4), (0x1ff6, 0x1ffc), (0x200c, 0x200d), (0x203f, 0x2040),
    (0x2054, 0x2054), (0x2071, 0x2071), (0x207f, 0x207f), (0x2090, 0x209c), (0x20d0, 0x20f0), (0x2102, 0x2102),
    (0x2107, 0x2107), (0x210a, 0x2113), (0x2115, 0x2115), (0x2119, 0x211d), (0x2124, 0x2124), (0x2126, 0x2126),
    (0x2128, 0x2128), (0x212a, 0x212d), (0x212f, 0x2139), (0x213c, 0x213f), (0x2145, 0x2149), (0x214e, 0x214e),
    (0x2160, 0x2188), (0x24b6, 0x24e9), (0x2c00, 0x2ce4), (0x2ceb, 0x2cf3), (0x2d00, 0x2d25), (0x2d27, 0x2d27),
    (0x2d2d, 0x2d2d), (0x2d30, 0x2d67), (0x2d6f, 0x2d6f), (0x2d7f, 0x2d96), (0x2da0, 0x2da6), (0x2da8, 0x2dae),
    (0x2db0, 0x2db6), (0x2db8, 0x2dbe), (0x2dc0, 0x2dc6), (0x2dc8, 0x2dce), (0x2dd0, 0x2dd6), (0x2dd8, 0x2dde),
    (0x2de0, 0x2dff), (0x2e2f, 0x2e2f), (0x3005, 0x3007), (0x3021, 0x302f), (0x3031, 0x3035), (0x3038, 0x303c),
    (0x3041, 0x3096), (0x3099, 0x309a), (0x309d, 0x309f), (0x30a1, 0x30fa), (0x30fc, 0x30ff), (0x3105, 0x312f),
    (0x3131, 0x318e), (0x31a0, 0x31bf), (0x31f0, 0x31ff), (0x3400, 0x4dbf), (0x4e00, 0xa48c), (0xa4d0, 0xa4fd),
    (0xa500, 0xa60c), (0xa610, 0xa62b), (0xa640, 0xa672), (0xa674, 0xa67d), (0xa67f, 0xa6f1), (0xa717, 0xa71f),
    (0xa722, 0xa788), (0xa78b, 0xa7dc), (0xa7f1, 0xa827), (0xa82c, 0xa82c), (0xa840, 0xa873), (0xa880, 0xa8c5),
    (0xa8d0, 0xa8d9), (0xa8e0, 0xa8f7), (0xa8fb, 0xa8fb), (0xa8fd, 0xa92d), (0xa930, 0xa953), (0xa960, 0xa97c),
    (0xa980, 0xa9c0), (0xa9cf, 0xa9d9), (0xa9e0, 0xa9fe), (0xaa00, 0xaa36), (0xaa40, 0xaa4d), (0xaa50, 0xaa59),
    (0xaa60, 0xaa76), (0xaa7a, 0xaac2), (0xaadb, 0xaadd), (0xaae0, 0xaaef), (0xaaf2, 0xaaf6), (0xab01, 0xab06),
    (0xab09, 0xab0e), (0xab11, 0xab16), (0xab20, 0xab26), (0xab28, 0xab2e), (0xab30, 0xab5a), (0xab5c, 0xab69),
    (0xab70, 0xabea), (0xabec, 0xabed), (0xabf0, 0xabf9), (0xac00, 0xd7a3), (0xd7b0, 0xd7c6), (0xd7cb, 0xd7fb),
    (0xf870, 0xf87f), (0xf882, 0xf882), (0xf884, 0xf89f), (0xf8a2, 0xf8a7), (0xf8b8, 0xf8b8), (0xf8c1, 0xf8d6),
    (0xf900, 0xfa6d), (0xfa70, 0xfad9), (0xfb00, 0xfb06), (0xfb13, 0xfb17), (0xfb1d, 0xfb28), (0xfb2a, 0xfb36),
    (0xfb38, 0xfb3c), (0xfb3e, 0xfb3e), (0xfb40, 0xfb41), (0xfb43, 0xfb44), (0xfb46, 0xfbb1), (0xfbd3, 0xfd3d),
    (0xfd50, 0xfd8f), (0xfd92, 0xfdc7), (0xfdf0, 0xfdfb), (0xfe00, 0xfe0f), (0xfe20, 0xfe2f), (0xfe33, 0xfe34),
    (0xfe4d, 0xfe4f), (0xfe70, 0xfe74), (0xfe76, 0xfefc), (0xff10, 0xff19), (0xff21, 0xff3a), (0xff3f, 0xff3f),
    (0xff41, 0xff5a), (0xff66, 0xffbe), (0xffc2, 0xffc7), (0xffca, 0xffcf), (0xffd2, 0xffd7), (0xffda, 0xffdc),
    (0x10000, 0x1000b), (0x1000d, 0x10026), (0x10028, 0x1003a), (0x1003c, 0x1003d), (0x1003f, 0x1004d),
    (0x10050, 0x1005d), (0x10080, 0x100fa), (0x10140, 0x10174), (0x101fd, 0x101fd), (0x10280, 0x1029c),
    (0x102a0, 0x102d0), (0x102e0, 0x102e0), (0x10300, 0x1031f), (0x1032d, 0x1034a), (0x10350, 0x1037a),
    (0x10380, 0x1039d), (0x103a0, 0x103c3), (0x103c8, 0x103cf), (0x103d1, 0x103d5), (0x10400, 0x1049d),
    (0x104a0, 0x104a9), (0x104b0, 0x104d3), (0x104d8, 0x104fb), (0x10500, 0x10527), (0x10530, 0x10563),
    (0x10570, 0x1057a), (0x1057c, 0x1058a), (0x1058c, 0x10592), (0x10594, 0x10595), (0x10597, 0x105a1),
    (0x105a3, 0x105b1), (0x105b3, 0x105b9), (0x105bb, 0x105bc), (0x105c0, 0x105f3), (0x10600, 0x10736),
    (0x10740, 0x10755), (0x10760, 0x10767), (0x10780, 0x10785), (0x10787, 0x107b0), (0x107b2, 0x107ba),
    (0x10800, 0x10805), (0x10808, 0x10808), (0x1080a, 0x10835), (0x10837, 0x10838), (0x1083c, 0x1083c),
    (0x1083f, 0x10855), (0x10860, 0x10876), (0x10880, 0x1089e), (0x108e0, 0x108f2), (0x108f4, 0x108f5),
    (0x10900, 0x10915), (0x10920, 0x10939), (0x10940, 0x10959), (0x10980, 0x109b7), (0x109be, 0x109bf),
    (0x10a00, 0x10a03), (0x10a05, 0x10a06), (0x10a0c, 0x10a13), (0x10a15, 0x10a17), (0x10a19, 0x10a35),
    (0x10a38, 0x10a3a), (0x10a3f, 0x10a3f), (0x10a60, 0x10a7c), (0x10a80, 0x10a9c), (0x10ac0, 0x10ac7),
    (0x10ac9, 0x10ae6), (0x10b00, 0x10b35), (0x10b40, 0x10b55), (0x10b60, 0x10b72), (0x10b80, 0x10b91),
    (0x10c00, 0x10c48), (0x10c80, 0x10cb2), (0x10cc0, 0x10cf2), (0x10d00, 0x10d27), (0x10d30, 0x10d39),
    (0x10d40, 0x10d65), (0x10d69, 0x10d6d), (0x10d6f, 0x10d85), (0x10e80, 0x10ea9), (0x10eab, 0x10eac),
    (0x10eb0, 0x10eb1), (0x10ec2, 0x10ec7), (0x10efa, 0x10f1c), (0x10f27, 0x10f27), (0x10f30, 0x10f50),
    (0x10f70, 0x10f85), (0x10fb0, 0x10fc4), (0x10fe0, 0x10ff6), (0x11000, 0x11046), (0x11066, 0x11075),
    (0x1107f, 0x110ba), (0x110c2, 0x110c2), (0x110d0, 0x110e8), (0x110f0, 0x110f9), (0x11100, 0x11134),
    (0x11136, 0x1113f), (0x11144, 0x11147), (0x11150, 0x11173), (0x11176, 0x11176), (0x11180, 0x111c4),
    (0x111c9, 0x111cc), (0x111ce, 0x111da), (0x111dc, 0x111dc), (0x11200, 0x11211), (0x11213, 0x11237),
    (0x1123e, 0x11241), (0x11280, 0x11286), (0x11288, 0x11288), (0x1128a, 0x1128d), (0x1128f, 0x1129d),
    (0x1129f, 0x112a8), (0x112b0, 0x112ea), (0x112f0, 0x112f9), (0x11300, 0x11303), (0x11305, 0x1130c),
    (0x1130f, 0x11310), (0x11313, 0x11328), (0x1132a, 0x11330), (0x11332, 0x11333), (0x11335, 0x11339),
    (0x1133b, 0x11344), (0x11347, 0x11348), (0x1134b, 0x1134d), (0x11350, 0x11350), (0x11357, 0x11357),
    (0x1135d, 0x11363), (0x11366, 0x1136c), (0x11370, 0x11374), (0x11380, 0x11389), (0x1138b, 0x1138b),
    (0x1138e, 0x1138e), (0x11390, 0x113b5), (0x113b7, 0x113c0), (0x113c2, 0x113c2), (0x113c5, 0x113c5),
    (0x113c7, 0x113ca), (0x113cc, 0x113d3), (0x113e1, 0x113e2), (0x11400, 0x1144a), (0x11450, 0x11459),
    (0x1145e, 0x11461), (0x11480, 0x114c5), (0x114c7, 0x114c7), (0x114d0, 0x114d9), (0x11580, 0x115b5),
    (0x115b8, 0x115c0), (0x115d8, 0x115dd), (0x11600, 0x11640), (0x11644, 0x11644), (0x11650, 0x11659),
    (0x11680, 0x116b8), (0x116c0, 0x116c9), (0x116d0, 0x116e3), (0x11700, 0x1171a), (0x1171d, 0x1172b),
    (0x11730, 0x11739), (0x11740, 0x11746), (0x11800, 0x1183a), (0x118a0, 0x118e9), (0x118ff, 0x11906),
    (0x11909, 0x11909), (0x1190c, 0x11913), (0x11915, 0x11916), (0x11918, 0x11935), (0x11937, 0x11938),
    (0x1193b, 0x11943), (0x11950, 0x11959), (0x119a0, 0x119a7), (0x119aa, 0x119d7), (0x119da, 0x119e1),
    (0x119e3, 0x119e4), (0x11a00, 0x11a3e), (0x11a47, 0x11a47), (0x11a50, 0x11a99), (0x11a9d, 0x11a9d),
    (0x11ab0, 0x11af8), (0x11b60, 0x11b67), (0x11bc0, 0x11be0), (0x11bf0, 0x11bf9), (0x11c00, 0x11c08),
    (0x11c0a, 0x11c36), (0x11c38, 0x11c40), (0x11c50, 0x11c59), (0x11c72, 0x11c8f), (0x11c92, 0x11ca7),
    (0x11ca9, 0x11cb6), (0x11d00, 0x11d06), (0x11d08, 0x11d09), (0x11d0b, 0x11d36), (0x11d3a, 0x11d3a),
    (0x11d3c, 0x11d3d), (0x11d3f, 0x11d47), (0x11d50, 0x11d59), (0x11d60, 0x11d65), (0x11d67, 0x11d68),
    (0x11d6a, 0x11d8e), (0x11d90, 0x11d91), (0x11d93, 0x11d98), (0x11da0, 0x11da9), (0x11db0, 0x11ddb),
    (0x11de0, 0x11de9), (0x11ee0, 0x11ef6), (0x11f00, 0x11f10), (0x11f12, 0x11f3a), (0x11f3e, 0x11f42),
    (0x11f50, 0x11f5a), (0x11fb0, 0x11fb0), (0x12000, 0x12399), (0x12400, 0x1246e), (0x12480, 0x12543),
    (0x12f90, 0x12ff0), (0x13000, 0x1342f), (0x13440, 0x13455), (0x13460, 0x143fa), (0x14400, 0x14646),
    (0x16100, 0x16139), (0x16800, 0x16a38), (0x16a40, 0x16a5e), (0x16a60, 0x16a69), (0x16a70, 0x16abe),
    (0x16ac0, 0x16ac9), (0x16ad0, 0x16aed), (0x16af0, 0x16af4), (0x16b00, 0x16b36), (0x16b40, 0x16b43),
    (0x16b50, 0x16b59), (0x16b63, 0x16b77), (0x16b7d, 0x16b8f), (0x16d40, 0x16d6c), (0x16d70, 0x16d79),
    (0x16e40, 0x16e7f), (0x16ea0, 0x16eb8), (0x16ebb, 0x16ed3), (0x16f00, 0x16f4a), (0x16f4f, 0x16f87),
    (0x16f8f, 0x16f9f), (0x16fe0, 0x16fe1), (0x16fe3, 0x16fe4), (0x16ff0, 0x16ff6), (0x17000, 0x18cd5),
    (0x18cff, 0x18d1e), (0x18d80, 0x18df2), (0x1aff0, 0x1aff3), (0x1aff5, 0x1affb), (0x1affd, 0x1affe),
    (0x1b000, 0x1b122), (0x1b132, 0x1b132), (0x1b150, 0x1b152), (0x1b155, 0x1b155), (0x1b164, 0x1b167),
    (0x1b170, 0x1b2fb), (0x1bc00, 0x1bc6a), (0x1bc70, 0x1bc7c), (0x1bc80, 0x1bc88), (0x1bc90, 0x1bc99),
    (0x1bc9d, 0x1bc9e), (0x1ccf0, 0x1ccf9), (0x1cf00, 0x1cf2d), (0x1cf30, 0x1cf46), (0x1d165, 0x1d169),
    (0x1d16d, 0x1d172), (0x1d17b, 0x1d182), (0x1d185, 0x1d18b), (0x1d1aa, 0x1d1ad), (0x1d242, 0x1d244),
    (0x1d400, 0x1d454), (0x1d456, 0x1d49c), (0x1d49e, 0x1d49f), (0x1d4a2, 0x1d4a2), (0x1d4a5, 0x1d4a6),
    (0x1d4a9, 0x1d4ac), (0x1d4ae, 0x1d4b9), (0x1d4bb, 0x1d4bb), (0x1d4bd, 0x1d4c3), (0x1d4c5, 0x1d505),
    (0x1d507, 0x1d50a), (0x1d50d, 0x1d514), (0x1d516, 0x1d51c), (0x1d51e, 0x1d539), (0x1d53b, 0x1d53e),
    (0x1d540, 0x1d544), (0x1d546, 0x1d546), (0x1d54a, 0x1d550), (0x1d552, 0x1d6a5), (0x1d6a8, 0x1d6c0),
    (0x1d6c2, 0x1d6da), (0x1d6dc, 0x1d6fa), (0x1d6fc, 0x1d714), (0x1d716, 0x1d734), (0x1d736, 0x1d74e),
    (0x1d750, 0x1d76e), (0x1d770, 0x1d788), (0x1d78a, 0x1d7a8), (0x1d7aa, 0x1d7c2), (0x1d7c4, 0x1d7cb),
    (0x1d7ce, 0x1d7ff), (0x1da00, 0x1da36), (0x1da3b, 0x1da6c), (0x1da75, 0x1da75), (0x1da84, 0x1da84),
    (0x1da9b, 0x1da9f), (0x1daa1, 0x1daaf), (0x1df00, 0x1df1e), (0x1df25, 0x1df2a), (0x1e000, 0x1e006),
    (0x1e008, 0x1e018), (0x1e01b, 0x1e021), (0x1e023, 0x1e024), (0x1e026, 0x1e02a), (0x1e030, 0x1e06d),
    (0x1e08f, 0x1e08f), (0x1e100, 0x1e12c), (0x1e130, 0x1e13d), (0x1e140, 0x1e149), (0x1e14e, 0x1e14e),
    (0x1e290, 0x1e2ae), (0x1e2c0, 0x1e2f9), (0x1e4d0, 0x1e4f9), (0x1e5d0, 0x1e5fa), (0x1e6c0, 0x1e6de),
    (0x1e6e0, 0x1e6f5), (0x1e6fe, 0x1e6ff), (0x1e7e0, 0x1e7e6), (0x1e7e8, 0x1e7eb), (0x1e7ed, 0x1e7ee),
    (0x1e7f0, 0x1e7fe), (0x1e800, 0x1e8c4), (0x1e8d0, 0x1e8d6), (0x1e900, 0x1e94b), (0x1e950, 0x1e959),
    (0x1ee00, 0x1ee03), (0x1ee05, 0x1ee1f), (0x1ee21, 0x1ee22), (0x1ee24, 0x1ee24), (0x1ee27, 0x1ee27),
    (0x1ee29, 0x1ee32), (0x1ee34, 0x1ee37), (0x1ee39, 0x1ee39), (0x1ee3b, 0x1ee3b), (0x1ee42, 0x1ee42),
    (0x1ee47, 0x1ee47), (0x1ee49, 0x1ee49), (0x1ee4b, 0x1ee4b), (0x1ee4d, 0x1ee4f), (0x1ee51, 0x1ee52),
    (0x1ee54, 0x1ee54), (0x1ee57, 0x1ee57), (0x1ee59, 0x1ee59), (0x1ee5b, 0x1ee5b), (0x1ee5d, 0x1ee5d),
    (0x1ee5f, 0x1ee5f), (0x1ee61, 0x1ee62), (0x1ee64, 0x1ee64), (0x1ee67, 0x1ee6a), (0x1ee6c, 0x1ee72),
    (0x1ee74, 0x1ee77), (0x1ee79, 0x1ee7c), (0x1ee7e, 0x1ee7e), (0x1ee80, 0x1ee89), (0x1ee8b, 0x1ee9b),
    (0x1eea1, 0x1eea3), (0x1eea5, 0x1eea9), (0x1eeab, 0x1eebb), (0x1f130, 0x1f149), (0x1f150, 0x1f169),
    (0x1f170, 0x1f189), (0x1fbf0, 0x1fbf9), (0x20000, 0x2a6df), (0x2a700, 0x2b81d), (0x2b820, 0x2cead),
    (0x2ceb0, 0x2ebe0), (0x2ebf0, 0x2ee5d), (0x2f800, 0x2fa1d), (0x30000, 0x3134a), (0x31350, 0x33479),
    (0xe0100, 0xe01ef),
)
KEY_WORD_STARTS = tuple(a for a, _ in KEY_WORD_RANGES)


def key_units(text):
    """`text` as its UTF-16 units, one character each (a pair as its two halves), as KeyInText's ranges count."""
    if not KEY_ASTRAL.search(text):
        return text
    data = text.encode("utf-16-le", "surrogatepass")
    return "".join(chr(int.from_bytes(data[i:i + 2], "little")) for i in range(0, len(data), 2))


def key_rune(units, at, end=None):
    """The character that begins at unit `at`: a whole pair, else U+FFFD for half of one."""
    end = len(units) if end is None else end
    unit = units[at]
    if "\ud800" <= unit <= "\udbff" and at + 1 < end and "\udc00" <= units[at + 1] <= "\udfff":
        return chr(0x10000 + ((ord(unit) - 0xD800) << 10) + ord(units[at + 1]) - 0xDC00)
    return "\ufffd" if "\ud800" <= unit <= "\udfff" else unit


def key_boundary(units, at):
    """ICU's `\b` (KeyInText.cs Boundary): none before a scalar that it looks past (KEY_BOUNDARY_SKIPS: the marks, the
    format characters and the spacing marks that extend a grapheme); else a word character on one side and none on the
    other, with those scalars before the place skipped."""
    here = False
    if at < len(units):
        rune = key_rune(units, at)
        if ord(rune) in KEY_BOUNDARY_SKIPS:
            return False
        here = key_word(rune)
    before, end = False, at
    while end > 0:
        if end >= 2 and "\udc00" <= units[end - 1] <= "\udfff" and "\ud800" <= units[end - 2] <= "\udbff":
            rune, end = key_rune(units, end - 2), end - 2
        else:
            rune, end = ("\ufffd" if "\ud800" <= units[end - 1] <= "\udfff" else units[end - 1]), end - 1
        if ord(rune) in KEY_BOUNDARY_SKIPS:
            continue
        before = key_word(rune)
        break
    return here != before


def key_word(rune):
    """A word character as ICU reads one: a scalar of KEY_WORD_RANGES, the table of ICU's \\w that the Mac measured
    (bisect over its starts)."""
    code = ord(rune)
    at = bisect.bisect_right(KEY_WORD_STARTS, code) - 1
    return at >= 0 and code <= KEY_WORD_RANGES[at][1]


def key_shape_finds(units, shape):
    """Each match of one shape whose word boundaries hold where ICU sees them, as NSRegularExpression gives them: the
    first match at or after the end of the one before, at the first start whose boundaries hold. A shape with a start
    (KEY_SHAPE_HEADS) is tried only where its start and ICU's boundary are, in one pass (key_shape_finds_by_start, the
    same finds as a search from each start)."""
    regex, before, after, head, run = shape
    if head is None:                                # the private key's, the one shape with no \\b
        return key_private_finds(units)
    return key_shape_finds_by_start(units, regex, after, head, run)


def key_private_finds(units):
    """The finds of the private key's shape, as a search from the end of each find gives them: the leftmost header,
    with the first END line that begins at most KEY_PRIVATE_MOST units after it (the lazy part of the shape), else the
    header alone."""
    out, at, ends = [], 0, None
    while True:
        header = KEY_PRIVATE_HEAD.search(units, at)
        if not header:
            return out
        if ends is None:
            ends = [m.start() for m in KEY_PRIVATE_ENDS.finditer(units)]       # every start of an END line, once
        end, i = header.end(), bisect.bisect_left(ends, header.end())
        if i < len(ends) and ends[i] - header.end() <= KEY_PRIVATE_MOST:
            end = KEY_PRIVATE_END.match(units, ends[i]).end()
        out.append((header.start(), end))
        at = end


def key_shape_finds_by_start(units, regex, after, head, run):
    """key_shape_finds for a shape that begins with \\b and its start `head`: each start in the order of the text,
    from the end of the last find, whose boundary holds, tried in place (`match` at a place is the try that a search
    makes there); with `run`, a failed try leaves out the starts inside its run that cannot match (KEY_SHAPE_RUN): all
    of them when its first part has at most KEY_TOKEN_PART letters, else those before the run's last KEY_TOKEN_PART + 3
    units."""
    out, at = [], 0
    for c in head.finditer(units):
        start = c.start()
        if start < at or not key_boundary(units, start):
            continue
        m = regex.match(units, start)
        if m and (not after or key_boundary(units, m.end())):
            out.append((start, m.end()))
            at = m.end() if m.end() > start else start + 1
        elif not m and run:
            # The shared spec of 28 November 2026 (knowledge-key-followups-spec.md, S1): each part of the signed token
            # takes at most KEY_TOKEN_PART letters, so ICU's backtrack stack cannot overflow. After a failed try at s,
            # with e the end of its run and L = e - s - 3 its first part's letters: each later start before e fails
            # too when L <= KEY_TOKEN_PART (the same rest, a shorter first part), so the walk goes on at e; when L is
            # longer, each start whose first part is too long fails, and a later one can match, so it goes on at
            # e - KEY_TOKEN_PART - 3 (" eyJ" + 5,000 letters + "-eyJ..." finds the later token).
            e = KEY_SHAPE_RUN.match(units, start).end()
            at = e if e - start - 3 <= KEY_TOKEN_PART else e - KEY_TOKEN_PART - 3
    return out


# The two joiner tables of the shared key rule (the Mac's KeyInText and the Windows app's port), as ranges of scalars
# [first, last] MEASURED on the Mac that writes app/vectors/key-in-text.json ("tables"), so that no copy of the rule
# depends on its own runtime's Unicode data (the Door area's and the coordinator's reads of 25 November 2026: this
# Python, 3.12, has Unicode 15.0, older than Apple's). test_knowledge holds both equal to the vectors file.
# KEY_ADDRESS_MARK_RANGES: the units of the BMP after which a word's "://", "?" or "#" does not count (key_stands), as
# NSString's search on main reads them (Mn, Me, U+200C and the spacing marks that extend a letter).
KEY_ADDRESS_MARK_RANGES = (
    (0x0300, 0x036F), (0x0483, 0x0489), (0x0591, 0x05BD), (0x05BF, 0x05BF), (0x05C1, 0x05C2), (0x05C4, 0x05C5),
    (0x05C7, 0x05C7), (0x0610, 0x061A), (0x064B, 0x065F), (0x0670, 0x0670), (0x06D6, 0x06DC), (0x06DF, 0x06E4),
    (0x06E7, 0x06E8), (0x06EA, 0x06ED), (0x0711, 0x0711), (0x0730, 0x074A), (0x07A6, 0x07B0), (0x07EB, 0x07F3),
    (0x07FD, 0x07FD), (0x0816, 0x0819), (0x081B, 0x0823), (0x0825, 0x0827), (0x0829, 0x082D), (0x0859, 0x085B),
    (0x0897, 0x089F), (0x08CA, 0x08E1), (0x08E3, 0x0902), (0x093A, 0x093A), (0x093C, 0x093C), (0x0941, 0x0948),
    (0x094D, 0x094D), (0x0951, 0x0957), (0x0962, 0x0963), (0x0981, 0x0981), (0x09BC, 0x09BC), (0x09BE, 0x09BE),
    (0x09C1, 0x09C4), (0x09CD, 0x09CD), (0x09D7, 0x09D7), (0x09E2, 0x09E3), (0x09FE, 0x09FE), (0x0A01, 0x0A02),
    (0x0A3C, 0x0A3C), (0x0A41, 0x0A42), (0x0A47, 0x0A48), (0x0A4B, 0x0A4D), (0x0A51, 0x0A51), (0x0A70, 0x0A71),
    (0x0A75, 0x0A75), (0x0A81, 0x0A82), (0x0ABC, 0x0ABC), (0x0AC1, 0x0AC5), (0x0AC7, 0x0AC8), (0x0ACD, 0x0ACD),
    (0x0AE2, 0x0AE3), (0x0AFA, 0x0AFF), (0x0B01, 0x0B01), (0x0B3C, 0x0B3C), (0x0B3E, 0x0B3F), (0x0B41, 0x0B44),
    (0x0B4D, 0x0B4D), (0x0B55, 0x0B57), (0x0B62, 0x0B63), (0x0B82, 0x0B82), (0x0BBE, 0x0BBE), (0x0BC0, 0x0BC0),
    (0x0BCD, 0x0BCD), (0x0BD7, 0x0BD7), (0x0C00, 0x0C00), (0x0C04, 0x0C04), (0x0C3C, 0x0C3C), (0x0C3E, 0x0C40),
    (0x0C46, 0x0C48), (0x0C4A, 0x0C4D), (0x0C55, 0x0C56), (0x0C62, 0x0C63), (0x0C81, 0x0C81), (0x0CBC, 0x0CBC),
    (0x0CBF, 0x0CC0), (0x0CC2, 0x0CC2), (0x0CC6, 0x0CC8), (0x0CCA, 0x0CCD), (0x0CD5, 0x0CD6), (0x0CE2, 0x0CE3),
    (0x0D00, 0x0D01), (0x0D3B, 0x0D3C), (0x0D3E, 0x0D3E), (0x0D41, 0x0D44), (0x0D4D, 0x0D4D), (0x0D57, 0x0D57),
    (0x0D62, 0x0D63), (0x0D81, 0x0D81), (0x0DCA, 0x0DCA), (0x0DCF, 0x0DCF), (0x0DD2, 0x0DD4), (0x0DD6, 0x0DD6),
    (0x0DDF, 0x0DDF), (0x0E31, 0x0E31), (0x0E34, 0x0E3A), (0x0E47, 0x0E4E), (0x0EB1, 0x0EB1), (0x0EB4, 0x0EBC),
    (0x0EC8, 0x0ECE), (0x0F18, 0x0F19), (0x0F35, 0x0F35), (0x0F37, 0x0F37), (0x0F39, 0x0F39), (0x0F71, 0x0F7E),
    (0x0F80, 0x0F84), (0x0F86, 0x0F87), (0x0F8D, 0x0F97), (0x0F99, 0x0FBC), (0x0FC6, 0x0FC6), (0x102D, 0x1030),
    (0x1032, 0x1037), (0x1039, 0x103A), (0x103D, 0x103E), (0x1058, 0x1059), (0x105E, 0x1060), (0x1071, 0x1074),
    (0x1082, 0x1082), (0x1085, 0x1086), (0x108D, 0x108D), (0x109D, 0x109D), (0x135D, 0x135F), (0x1712, 0x1715),
    (0x1732, 0x1734), (0x1752, 0x1753), (0x1772, 0x1773), (0x17B4, 0x17B5), (0x17B7, 0x17BD), (0x17C6, 0x17C6),
    (0x17C9, 0x17D3), (0x17DD, 0x17DD), (0x180B, 0x180D), (0x180F, 0x180F), (0x1885, 0x1886), (0x18A9, 0x18A9),
    (0x1920, 0x1922), (0x1927, 0x1928), (0x1932, 0x1932), (0x1939, 0x193B), (0x1A17, 0x1A18), (0x1A1B, 0x1A1B),
    (0x1A56, 0x1A56), (0x1A58, 0x1A5E), (0x1A60, 0x1A60), (0x1A62, 0x1A62), (0x1A65, 0x1A6C), (0x1A73, 0x1A7C),
    (0x1A7F, 0x1A7F), (0x1AB0, 0x1ADD), (0x1AE0, 0x1AEB), (0x1B00, 0x1B03), (0x1B34, 0x1B3D), (0x1B42, 0x1B44),
    (0x1B6B, 0x1B73), (0x1B80, 0x1B81), (0x1BA2, 0x1BA5), (0x1BA8, 0x1BAD), (0x1BE6, 0x1BE6), (0x1BE8, 0x1BE9),
    (0x1BED, 0x1BED), (0x1BEF, 0x1BF3), (0x1C2C, 0x1C33), (0x1C36, 0x1C37), (0x1CD0, 0x1CD2), (0x1CD4, 0x1CE0),
    (0x1CE2, 0x1CE8), (0x1CED, 0x1CED), (0x1CF4, 0x1CF4), (0x1CF8, 0x1CF9), (0x1DC0, 0x1DFF), (0x200C, 0x200C),
    (0x20D0, 0x20F0), (0x2CEF, 0x2CF1), (0x2D7F, 0x2D7F), (0x2DE0, 0x2DFF), (0x302A, 0x302F), (0x3099, 0x309A),
    (0xA66F, 0xA672), (0xA674, 0xA67D), (0xA69E, 0xA69F), (0xA6F0, 0xA6F1), (0xA802, 0xA802), (0xA806, 0xA806),
    (0xA80B, 0xA80B), (0xA825, 0xA826), (0xA82C, 0xA82C), (0xA8C4, 0xA8C5), (0xA8E0, 0xA8F1), (0xA8FF, 0xA8FF),
    (0xA926, 0xA92D), (0xA947, 0xA951), (0xA953, 0xA953), (0xA980, 0xA982), (0xA9B3, 0xA9B3), (0xA9B6, 0xA9B9),
    (0xA9BC, 0xA9BD), (0xA9C0, 0xA9C0), (0xA9E5, 0xA9E5), (0xAA29, 0xAA2E), (0xAA31, 0xAA32), (0xAA35, 0xAA36),
    (0xAA43, 0xAA43), (0xAA4C, 0xAA4C), (0xAA7C, 0xAA7C), (0xAAB0, 0xAAB0), (0xAAB2, 0xAAB4), (0xAAB7, 0xAAB8),
    (0xAABE, 0xAABF), (0xAAC1, 0xAAC1), (0xAAEC, 0xAAED), (0xAAF6, 0xAAF6), (0xABE5, 0xABE5), (0xABE8, 0xABE8),
    (0xABED, 0xABED), (0xFB1E, 0xFB1E), (0xFE00, 0xFE0F), (0xFE20, 0xFE2F), (0xFF9E, 0xFF9F))

# KEY_BOUNDARY_SKIP_RANGES: the scalars that ICU's \b looks past (key_boundary): Mn, Me, Cf, the spacing marks that
# extend a grapheme (34 of the BMP, 29 astral) and Apple's private-use U+F870-F87F, U+F884-F899 and U+F89F.
KEY_BOUNDARY_SKIP_RANGES = (
    (0x00AD, 0x00AD), (0x0300, 0x036F), (0x0483, 0x0489), (0x0591, 0x05BD), (0x05BF, 0x05BF), (0x05C1, 0x05C2),
    (0x05C4, 0x05C5), (0x05C7, 0x05C7), (0x0600, 0x0605), (0x0610, 0x061A), (0x061C, 0x061C), (0x064B, 0x065F),
    (0x0670, 0x0670), (0x06D6, 0x06DD), (0x06DF, 0x06E4), (0x06E7, 0x06E8), (0x06EA, 0x06ED), (0x070F, 0x070F),
    (0x0711, 0x0711), (0x0730, 0x074A), (0x07A6, 0x07B0), (0x07EB, 0x07F3), (0x07FD, 0x07FD), (0x0816, 0x0819),
    (0x081B, 0x0823), (0x0825, 0x0827), (0x0829, 0x082D), (0x0859, 0x085B), (0x0890, 0x0891), (0x0897, 0x089F),
    (0x08CA, 0x0902), (0x093A, 0x093A), (0x093C, 0x093C), (0x0941, 0x0948), (0x094D, 0x094D), (0x0951, 0x0957),
    (0x0962, 0x0963), (0x0981, 0x0981), (0x09BC, 0x09BC), (0x09BE, 0x09BE), (0x09C1, 0x09C4), (0x09CD, 0x09CD),
    (0x09D7, 0x09D7), (0x09E2, 0x09E3), (0x09FE, 0x09FE), (0x0A01, 0x0A02), (0x0A3C, 0x0A3C), (0x0A41, 0x0A42),
    (0x0A47, 0x0A48), (0x0A4B, 0x0A4D), (0x0A51, 0x0A51), (0x0A70, 0x0A71), (0x0A75, 0x0A75), (0x0A81, 0x0A82),
    (0x0ABC, 0x0ABC), (0x0AC1, 0x0AC5), (0x0AC7, 0x0AC8), (0x0ACD, 0x0ACD), (0x0AE2, 0x0AE3), (0x0AFA, 0x0AFF),
    (0x0B01, 0x0B01), (0x0B3C, 0x0B3C), (0x0B3E, 0x0B3F), (0x0B41, 0x0B44), (0x0B4D, 0x0B4D), (0x0B55, 0x0B57),
    (0x0B62, 0x0B63), (0x0B82, 0x0B82), (0x0BBE, 0x0BBE), (0x0BC0, 0x0BC0), (0x0BCD, 0x0BCD), (0x0BD7, 0x0BD7),
    (0x0C00, 0x0C00), (0x0C04, 0x0C04), (0x0C3C, 0x0C3C), (0x0C3E, 0x0C40), (0x0C46, 0x0C48), (0x0C4A, 0x0C4D),
    (0x0C55, 0x0C56), (0x0C62, 0x0C63), (0x0C81, 0x0C81), (0x0CBC, 0x0CBC), (0x0CBF, 0x0CC0), (0x0CC2, 0x0CC2),
    (0x0CC6, 0x0CC8), (0x0CCA, 0x0CCD), (0x0CD5, 0x0CD6), (0x0CE2, 0x0CE3), (0x0D00, 0x0D01), (0x0D3B, 0x0D3C),
    (0x0D3E, 0x0D3E), (0x0D41, 0x0D44), (0x0D4D, 0x0D4D), (0x0D57, 0x0D57), (0x0D62, 0x0D63), (0x0D81, 0x0D81),
    (0x0DCA, 0x0DCA), (0x0DCF, 0x0DCF), (0x0DD2, 0x0DD4), (0x0DD6, 0x0DD6), (0x0DDF, 0x0DDF), (0x0E31, 0x0E31),
    (0x0E34, 0x0E3A), (0x0E47, 0x0E4E), (0x0EB1, 0x0EB1), (0x0EB4, 0x0EBC), (0x0EC8, 0x0ECE), (0x0F18, 0x0F19),
    (0x0F35, 0x0F35), (0x0F37, 0x0F37), (0x0F39, 0x0F39), (0x0F71, 0x0F7E), (0x0F80, 0x0F84), (0x0F86, 0x0F87),
    (0x0F8D, 0x0F97), (0x0F99, 0x0FBC), (0x0FC6, 0x0FC6), (0x102D, 0x1030), (0x1032, 0x1037), (0x1039, 0x103A),
    (0x103D, 0x103E), (0x1058, 0x1059), (0x105E, 0x1060), (0x1071, 0x1074), (0x1082, 0x1082), (0x1085, 0x1086),
    (0x108D, 0x108D), (0x109D, 0x109D), (0x135D, 0x135F), (0x1712, 0x1715), (0x1732, 0x1734), (0x1752, 0x1753),
    (0x1772, 0x1773), (0x17B4, 0x17B5), (0x17B7, 0x17BD), (0x17C6, 0x17C6), (0x17C9, 0x17D3), (0x17DD, 0x17DD),
    (0x180B, 0x180F), (0x1885, 0x1886), (0x18A9, 0x18A9), (0x1920, 0x1922), (0x1927, 0x1928), (0x1932, 0x1932),
    (0x1939, 0x193B), (0x1A17, 0x1A18), (0x1A1B, 0x1A1B), (0x1A56, 0x1A56), (0x1A58, 0x1A5E), (0x1A60, 0x1A60),
    (0x1A62, 0x1A62), (0x1A65, 0x1A6C), (0x1A73, 0x1A7C), (0x1A7F, 0x1A7F), (0x1AB0, 0x1ADD), (0x1AE0, 0x1AEB),
    (0x1B00, 0x1B03), (0x1B34, 0x1B3D), (0x1B42, 0x1B44), (0x1B6B, 0x1B73), (0x1B80, 0x1B81), (0x1BA2, 0x1BA5),
    (0x1BA8, 0x1BAD), (0x1BE6, 0x1BE6), (0x1BE8, 0x1BE9), (0x1BED, 0x1BED), (0x1BEF, 0x1BF3), (0x1C2C, 0x1C33),
    (0x1C36, 0x1C37), (0x1CD0, 0x1CD2), (0x1CD4, 0x1CE0), (0x1CE2, 0x1CE8), (0x1CED, 0x1CED), (0x1CF4, 0x1CF4),
    (0x1CF8, 0x1CF9), (0x1DC0, 0x1DFF), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x206F),
    (0x20D0, 0x20F0), (0x2CEF, 0x2CF1), (0x2D7F, 0x2D7F), (0x2DE0, 0x2DFF), (0x302A, 0x302F), (0x3099, 0x309A),
    (0xA66F, 0xA672), (0xA674, 0xA67D), (0xA69E, 0xA69F), (0xA6F0, 0xA6F1), (0xA802, 0xA802), (0xA806, 0xA806),
    (0xA80B, 0xA80B), (0xA825, 0xA826), (0xA82C, 0xA82C), (0xA8C4, 0xA8C5), (0xA8E0, 0xA8F1), (0xA8FF, 0xA8FF),
    (0xA926, 0xA92D), (0xA947, 0xA951), (0xA953, 0xA953), (0xA980, 0xA982), (0xA9B3, 0xA9B3), (0xA9B6, 0xA9B9),
    (0xA9BC, 0xA9BD), (0xA9C0, 0xA9C0), (0xA9E5, 0xA9E5), (0xAA29, 0xAA2E), (0xAA31, 0xAA32), (0xAA35, 0xAA36),
    (0xAA43, 0xAA43), (0xAA4C, 0xAA4C), (0xAA7C, 0xAA7C), (0xAAB0, 0xAAB0), (0xAAB2, 0xAAB4), (0xAAB7, 0xAAB8),
    (0xAABE, 0xAABF), (0xAAC1, 0xAAC1), (0xAAEC, 0xAAED), (0xAAF6, 0xAAF6), (0xABE5, 0xABE5), (0xABE8, 0xABE8),
    (0xABED, 0xABED), (0xF870, 0xF87F), (0xF884, 0xF899), (0xF89F, 0xF89F), (0xFB1E, 0xFB1E), (0xFE00, 0xFE0F),
    (0xFE20, 0xFE2F), (0xFEFF, 0xFEFF), (0xFF9E, 0xFF9F), (0xFFF9, 0xFFFB), (0x101FD, 0x101FD), (0x102E0, 0x102E0),
    (0x10376, 0x1037A), (0x10A01, 0x10A03), (0x10A05, 0x10A06), (0x10A0C, 0x10A0F), (0x10A38, 0x10A3A),
    (0x10A3F, 0x10A3F), (0x10AE5, 0x10AE6), (0x10D24, 0x10D27), (0x10D69, 0x10D6D), (0x10EAB, 0x10EAC),
    (0x10EFA, 0x10EFF), (0x10F46, 0x10F50), (0x10F82, 0x10F85), (0x11001, 0x11001), (0x11038, 0x11046),
    (0x11070, 0x11070), (0x11073, 0x11074), (0x1107F, 0x11081), (0x110B3, 0x110B6), (0x110B9, 0x110BA),
    (0x110BD, 0x110BD), (0x110C2, 0x110C2), (0x110CD, 0x110CD), (0x11100, 0x11102), (0x11127, 0x1112B),
    (0x1112D, 0x11134), (0x11173, 0x11173), (0x11180, 0x11181), (0x111B6, 0x111BE), (0x111C0, 0x111C0),
    (0x111C9, 0x111CC), (0x111CF, 0x111CF), (0x1122F, 0x11231), (0x11234, 0x11237), (0x1123E, 0x1123E),
    (0x11241, 0x11241), (0x112DF, 0x112DF), (0x112E3, 0x112EA), (0x11300, 0x11301), (0x1133B, 0x1133C),
    (0x1133E, 0x1133E), (0x11340, 0x11340), (0x1134D, 0x1134D), (0x11357, 0x11357), (0x11366, 0x1136C),
    (0x11370, 0x11374), (0x113B8, 0x113B8), (0x113BB, 0x113C0), (0x113C2, 0x113C2), (0x113C5, 0x113C5),
    (0x113C7, 0x113C9), (0x113CE, 0x113D0), (0x113D2, 0x113D2), (0x113E1, 0x113E2), (0x11438, 0x1143F),
    (0x11442, 0x11444), (0x11446, 0x11446), (0x1145E, 0x1145E), (0x114B0, 0x114B0), (0x114B3, 0x114B8),
    (0x114BA, 0x114BA), (0x114BD, 0x114BD), (0x114BF, 0x114C0), (0x114C2, 0x114C3), (0x115AF, 0x115AF),
    (0x115B2, 0x115B5), (0x115BC, 0x115BD), (0x115BF, 0x115C0), (0x115DC, 0x115DD), (0x11633, 0x1163A),
    (0x1163D, 0x1163D), (0x1163F, 0x11640), (0x116AB, 0x116AB), (0x116AD, 0x116AD), (0x116B0, 0x116B7),
    (0x1171D, 0x1171D), (0x1171F, 0x1171F), (0x11722, 0x11725), (0x11727, 0x1172B), (0x1182F, 0x11837),
    (0x11839, 0x1183A), (0x11930, 0x11930), (0x1193B, 0x1193E), (0x11943, 0x11943), (0x119D4, 0x119D7),
    (0x119DA, 0x119DB), (0x119E0, 0x119E0), (0x11A01, 0x11A0A), (0x11A33, 0x11A38), (0x11A3B, 0x11A3E),
    (0x11A47, 0x11A47), (0x11A51, 0x11A56), (0x11A59, 0x11A5B), (0x11A8A, 0x11A96), (0x11A98, 0x11A99),
    (0x11B60, 0x11B60), (0x11B62, 0x11B64), (0x11B66, 0x11B66), (0x11C30, 0x11C36), (0x11C38, 0x11C3D),
    (0x11C3F, 0x11C3F), (0x11C92, 0x11CA7), (0x11CAA, 0x11CB0), (0x11CB2, 0x11CB3), (0x11CB5, 0x11CB6),
    (0x11D31, 0x11D36), (0x11D3A, 0x11D3A), (0x11D3C, 0x11D3D), (0x11D3F, 0x11D45), (0x11D47, 0x11D47),
    (0x11D90, 0x11D91), (0x11D95, 0x11D95), (0x11D97, 0x11D97), (0x11EF3, 0x11EF4), (0x11F00, 0x11F01),
    (0x11F36, 0x11F3A), (0x11F40, 0x11F42), (0x11F5A, 0x11F5A), (0x13430, 0x13440), (0x13447, 0x13455),
    (0x1611E, 0x16129), (0x1612D, 0x1612F), (0x16AF0, 0x16AF4), (0x16B30, 0x16B36), (0x16F4F, 0x16F4F),
    (0x16F8F, 0x16F92), (0x16FE4, 0x16FE4), (0x16FF0, 0x16FF1), (0x1BC9D, 0x1BC9E), (0x1BCA0, 0x1BCA3),
    (0x1CF00, 0x1CF2D), (0x1CF30, 0x1CF46), (0x1D165, 0x1D169), (0x1D16D, 0x1D182), (0x1D185, 0x1D18B),
    (0x1D1AA, 0x1D1AD), (0x1D242, 0x1D244), (0x1DA00, 0x1DA36), (0x1DA3B, 0x1DA6C), (0x1DA75, 0x1DA75),
    (0x1DA84, 0x1DA84), (0x1DA9B, 0x1DA9F), (0x1DAA1, 0x1DAAF), (0x1E000, 0x1E006), (0x1E008, 0x1E018),
    (0x1E01B, 0x1E021), (0x1E023, 0x1E024), (0x1E026, 0x1E02A), (0x1E08F, 0x1E08F), (0x1E130, 0x1E136),
    (0x1E2AE, 0x1E2AE), (0x1E2EC, 0x1E2EF), (0x1E4EC, 0x1E4EF), (0x1E5EE, 0x1E5EF), (0x1E6E3, 0x1E6E3),
    (0x1E6E6, 0x1E6E6), (0x1E6EE, 0x1E6EF), (0x1E6F5, 0x1E6F5), (0x1E8D0, 0x1E8D6), (0x1E944, 0x1E94A),
    (0xE0001, 0xE0001), (0xE0020, 0xE007F), (0xE0100, 0xE01EF))

KEY_ADDRESS_MARKS = frozenset(c for a, b in KEY_ADDRESS_MARK_RANGES for c in range(a, b + 1))
KEY_BOUNDARY_SKIPS = frozenset(c for a, b in KEY_BOUNDARY_SKIP_RANGES for c in range(a, b + 1))


def key_stands(units, at, end):
    """Whether a find that ends before unit `at` of a word that ends at `end` counts on the Mac: not when that unit is
    one of KEY_ADDRESS_MARKS, which extend the word for NSString's search (KeyInText.cs Stands). A half of a pair is
    not one of them, so a find before an astral mark counts, as it does on the Mac."""
    if at >= end:
        return True
    return ord(units[at]) not in KEY_ADDRESS_MARKS


def key_found(units, what, start, end):
    """The first find of `what` in units[start:end] that counts (key_stands), or -1."""
    at = units.find(what, start, end)
    while at >= 0 and not key_stands(units, at + len(what), end):
        at = units.find(what, at + 1, end)
    return at


def key_word_facts(units, word, end):
    """What KeyInText reads of the word units[word:end], found once for all its runs (the Door area's read: a run's own
    search from the word's start made one long word cost the square of its length): its first `://` that counts, the
    first `?` or `#` that counts after it, and the places where a picture's base64 stands (key_pictures)."""
    scheme = key_found(units, "://", word, end)
    query = -1
    if scheme >= 0:
        # the next `?` and the next `#` are kept apart, so each mark that does not count is passed once (linear)
        ask, mark = units.find("?", scheme + 3, end), units.find("#", scheme + 3, end)
        while ask >= 0 or mark >= 0:
            at = ask if mark < 0 or 0 <= ask < mark else mark
            if key_stands(units, at + 1, end):
                query = at
                break
            if at == ask:
                ask = units.find("?", ask + 1, end)
            else:
                mark = units.find("#", mark + 1, end)
    return {"scheme": scheme, "query": query, "pictures": key_pictures(units, word, end)}


def key_in_address_path(facts, start):
    """True when the run at `start` stands in the path of a web address of its word, after `://` and before its query
    or fragment (KeyInText.inAddressPath)."""
    scheme, query = facts["scheme"], facts["query"]
    return 0 <= scheme and scheme + 3 <= start and not 0 <= query < start


KEY_PICTURE_TYPE = re.compile(r"[A-Za-z0-9.+\-_;=%]*")     # a media type and its parameters (image/svg+xml;q=1)
KEY_PICTURE_DATA = re.compile(r"[A-Za-z0-9+/]*")            # base64's letters, without its "="
KEY_PICTURE_RUN = re.compile(r"[A-Za-z0-9+/]*=*")           # a run of base64: "=" only at its end


def key_pictures(units, word, end):
    """[(first, last)]: each place p of the word units[word:end] whose units before it, from the word's start, end in
    the base64 of a picture's `data:` address, as half-open ranges in the order of the word (KeyInText.Words.read, the
    shared rule of 25 November 2026): "data:image/", then ";base64,", with only the units of a media type and its
    parameters between them (KEY_PICTURE_TYPE), then base64's letters. Any other unit, also the "=" that ends the
    base64, ends the picture for good, until another "data:image/" whose last unit is at or after it. Found by searches,
    so a long word costs one pass."""
    out, gone = [], word        # gone: the unit at which the last picture ended
    while gone < end:
        image = units.find("data:image/", max(word, gone - 10), end)
        if image < 0:
            break
        kind = image + 11
        comma = KEY_PICTURE_TYPE.match(units, kind, end).end()
        if comma < end and units[comma] == "," and comma - 7 >= kind and units.startswith(";base64", comma - 7):
            data = KEY_PICTURE_DATA.match(units, comma + 1, end).end()
            out.append((comma + 1, data + 1))
            gone = data
            while gone < end and units[gone] == "=":
                gone += 1
        else:
            gone = comma
    return out


def key_in_data_uri(facts, start, units, end):
    """True when the run units[start:end] stands in an image's base64, an embedded image of a Markdown file, which is no
    key (the shared rule of 25 November 2026, with the Mac's KeyInText and the Windows app's port): the units before it
    in its word end in a picture's base64 (key_pictures), and the run itself is base64, with "=" only at its end. So a
    comma, a quote, a bracket or a colon before ";base64,", a run right after the "=" of a picture
    (`...Ggo=token=...`), a later ";base64," of the word, a data: URI of another type and a fake prefix are read as any
    text (the Windows readers' finds and the coordinator's validator)."""
    pictures = facts["pictures"]
    at = bisect.bisect_right(pictures, (start, len(units) + 1)) - 1
    return at >= 0 and pictures[at][0] <= start < pictures[at][1] and \
        KEY_PICTURE_RUN.fullmatch(units, start, end) is not None


def key_assigned(units, start, end):
    """(start, end) of the part of a run after its last `=` that is not base64's padding (KeyInText.assigned)."""
    body = units[start:end].rstrip("=")
    sign = body.rfind("=")
    return (start, end) if sign < 0 else (start + sign + 1, end)


def key_looks_random(run):
    """True when a run reads as random (KeyInText.looksRandom): capitals, small letters and digits all three, not a
    path, about as varied as random letters are, changing between them as often, and few runs of small letters."""
    if len(run) < 32 or run.startswith("/") or "//" in run:
        return False
    kinds = [0 if "A" <= c <= "Z" else 1 if "a" <= c <= "z" else 2 if "0" <= c <= "9" else 3 for c in run]
    if not (0 in kinds and 1 in kinds and 2 in kinds):
        return False
    counts = collections.Counter(run)
    total = float(len(run))
    entropy = -sum(n / total * math.log2(n / total) for n in counts.values())
    changes = sum(1 for a, b in zip(kinds, kinds[1:]) if a != b) / (total - 1)
    wordy = small = 0
    for kind in kinds + [0]:
        if kind == 1:
            small += 1
            continue
        if small >= 4:
            wordy += small
        small = 0
    return entropy >= 4.2 and changes >= 0.4 and wordy / total < 0.4


def keys_in_text(text):
    """Every part of `text` that looks like a key, as [(start, end)] in its UTF-16 units, in the order of the text
    (KeyInText.all): each key with a shape of its own, and each run that reads as random outside of them. Each word's
    start is found once (KEY_BREAK), so a long line costs one pass."""
    units = key_units(text)
    # The finds of the shapes by their start: none overlaps another, so their ends rise too, and a part [s, e) overlaps
    # one exactly when the last find that starts before e ends after s (bisect: 1 MiB of short keys in one pass, not
    # each find against the whole list, the coordinator's M5 of 25 November 2026: 18.7 s). The finds of one shape
    # never overlap each other (key_shape_finds goes on from the end of each), so each shape's new finds are checked
    # against the shapes before it only and merged in one sort of two sorted runs, never by an insert each: the inserts
    # moved the list's tail for each find, 35 s for 16 MiB of mixed shapes (the coordinator's validator, M1 of 28
    # November 2026).
    pairs, starts = [], []

    def overlaps(s, e):
        at = bisect.bisect_left(starts, e)
        return at > 0 and pairs[at - 1][1] > s
    for shape in KEY_SHAPES:
        new = [(s, e) for s, e in key_shape_finds(units, shape) if not overlaps(s, e)]
        if new:
            pairs = sorted(pairs + new)
            starts = [s for s, _ in pairs]
    found, breaks, words = list(pairs), None, {}
    for m in KEY_RUN.finditer(units):
        s, e = key_assigned(units, m.start(), m.end())
        if e - s < 32 or overlaps(s, e) or not key_looks_random(units[s:e]):
            continue
        if breaks is None:
            breaks = [b.start() for b in KEY_BREAK.finditer(units)]
        at = bisect.bisect_left(breaks, s)                  # the first break at or after the run's start
        word = breaks[at - 1] + 1 if at else 0
        if word not in words:
            words[word] = key_word_facts(units, word, breaks[at] if at < len(breaks) else len(units))
        if not key_in_address_path(words[word], s) and not key_in_data_uri(words[word], s, units, e):
            found.append((s, e))
    return sorted(found)


def key_parts(text):
    """The text of each part of `text` that looks like a key (keys_in_text)."""
    units = key_units(text)
    return [units[s:e].encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
            for s, e in keys_in_text(text)]


def knowledge_key_check(texts, kept=(), before=""):
    """Refusal knowledge_key when one of `texts` holds what looks like a key (key_parts) that `before`, the file's text
    before a change, does not hold already, and that the owner did not keep: `kept` holds the SHA-256 of each part that
    their "Keep it" kept (key_kept)."""
    for text in texts:
        if isinstance(text, str) and len(text.encode()) > KNOWLEDGE_LIMITS["owner"][1]:
            raise Refusal(413, f"the file is larger than {KNOWLEDGE_LIMITS['owner'][1] // MIB} MiB of Markdown")
    held = set(key_parts(before)) if before else set()     # the parts that the file held, as the app compares them
    for text in texts:
        if isinstance(text, str) and any(part not in held and hashlib.sha256(part.encode()).hexdigest() not in kept
                                         for part in key_parts(text)):
            raise Refusal(409, code="knowledge_key")


def knowledge_text(entry):
    """The text of one catalog file, or None: an owner's file from the hub's store when it holds it (R15), else from the
    commit of its catalog entry."""
    if entry["scope"] == "owner":
        try:
            data = owner_knowledge_bytes(entry["path"])
        except OwnerFileUnread:
            return None
        if data is not None:
            try:
                return data.decode("utf-8")
            except UnicodeError:
                return None
    repo = CFG.get("artifact_repo", CODE_DIR)
    try:
        return subprocess.run([*GIT_PLAIN, "-C", repo, "cat-file", "blob", f"{entry['commit']}:{entry['path']}"],
                              check=True, capture_output=True, timeout=5, env=git_who_env()).stdout.decode("utf-8")
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return None


def knowledge_slug(words):
    """A file name from a title or an address: a-z and 0-9 between hyphens, at most 60 characters."""
    plain = unicodedata.normalize("NFKD", words).encode("ascii", "ignore").decode().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:60].strip("-")
    return slug or "file-" + hashlib.sha256(words.encode()).hexdigest()[:8]


def knowledge_saved_text(text):
    """The text of an owner knowledge file as the hub saves it: one new line for each line end, and a space for each
    other control character. The key check reads this form (knowledge_key_check), because the saved file is what the
    apps and the agents read: a control character in the middle of a word ends that word there."""
    return LINE_CONTROL.sub(" ", text.replace("\r\n", "\n").replace("\r", "\n"))


def knowledge_content(title, source, how, text, heading=None, search=True):
    """The one form of an owner knowledge file: its title, the line "Source: <source> · <how> <date>" and the text.
    heading: the title and Source lines of a file that keeps its own (knowledge_replace). Refused when it is larger
    than an owner file can be, or when it holds a registered login."""
    text = knowledge_saved_text(text).strip()
    if not text:
        raise Refusal(400, "the text is empty")
    heading = heading or f"# {title}\n\nSource: {source} · {how} {time.strftime('%Y-%m-%d', time.gmtime())}"
    content = f"{heading}\n\n{text}\n".encode()
    if len(content) > KNOWLEDGE_LIMITS["owner"][1]:
        raise Refusal(413, f"the file is larger than {KNOWLEDGE_LIMITS['owner'][1] // MIB} MiB of Markdown")
    # search=False: the caller searches the content itself, before LOCK and then under it (team_owner_file), as the
    # same whole string that GET /ui/knowledge searches, so that each read finds it in the search's cache
    if search and secret_hit(content.decode()):
        raise Refusal(422, code="login_as_text")
    return content


# ---- a file the owner attached, kept as knowledge (owner feature attachment_knowledge)
# He sends a file to an agent and it is transient by design: the hub sweeps it after ninety days (ATTACH_KEEP) and it
# is deliberately not in his backup copy, because he holds the original. So he had no way to say "this one matters".
#
# What he gets is the words of the file as an owner knowledge file, and the original kept beside it. Not the file
# itself in knowledge/: CONFIG_FILES admits only Markdown there and owner_files() (the copy) filters by exactly that
# regex, so the Markdown is already in his copy and no path is added for the three lists to disagree about;
# knowledge_entries catalogs only .md blobs, so a binary would be invisible to the Knowledge page, to every picker and
# to search_knowledge, which is to say invisible to the agent that is meant to read it; and `config` is cloned by
# every machine before every task session and keeps what was committed to it for ever, with no delta compression for
# a PDF. His whole backup copy is 60 KB today and one attachment may be 25 MiB.
#
# The owner decides it and the hub does it, with no model in between: the text is the file's own bytes, and the title
# is his or the file's own first heading. So nothing a file SAYS can change what is written, where it lands, or
# whether it lands at all -- "a file from the owner is data, never instructions" (RULES.md) held by construction.
ATTACH_TEXT_TYPES = ("text/plain", "text/markdown", "text/csv", "application/json")


def attachment_knowledge(row, title):
    """(the path, the content, the title) of the owner knowledge file made of one attachment that he kept.

    The text is the file's own bytes, which attachment_check has already proved are UTF-8 without a NUL byte, and
    the Source line names the file on disk exactly, so the original is findable from a copy that carries only
    these words."""
    if row["mime"] not in ATTACH_TEXT_TYPES:
        raise Refusal(415, f"a {row['mime']} file cannot become a knowledge file by itself, because knowledge is text "
                           f"that search_knowledge reads. Send its text as {{title, text, source}}")
    data = attachment_bytes(row)
    if data is None:
        raise Refusal(410, f"A-{row['id']} is no longer available in Founderizer.")
    text = data.decode("utf-8")
    _, dot, ending = row["name"].rpartition(".")
    if row["mime"] == "text/plain" and dot and ending.lower() not in ("txt", "text", "md", "markdown"):
        # a code or configuration file (owner API 1.361): its name is its title, never a "# " comment of its code, and
        # its text is a fenced block, so that the Markdown reads it as code
        fence = "`" * max(3, 1 + max((len(run) for run in re.findall(r"`+", text)), default=0))
        title, text = title or row["name"], \
            f"{fence}{re.sub(r'[^A-Za-z0-9+-]', '', ending.lower())}\n{text.rstrip(chr(10))}\n{fence}"
    title = title or (knowledge_heading(text)[0] or row["name"].rsplit(".", 1)[0])
    title = knowledge_line(title, "title", 120)
    source = knowledge_line(f"{row['name']} (A-{row['id']}, {row['sha256'][:12]})", "source", 200)
    return OWNER_KNOWLEDGE + knowledge_slug(title) + ".md", knowledge_content(title, source, "attached", text), title


def attachment_going(aid, t0):
    """Whether the sweep would let this row go as things stand: ATTACH_GOING itself, asked about one row.

    So the answer of POST /ui/attachments/<id>/keep cannot drift from what the sweep actually does -- there is one
    definition of what goes, and the count, the delete and this all read it. True for a file that the next sweep
    takes, which is what a file he has just stopped keeping wants to say."""
    return bool(q1(f"SELECT a.id {ATTACH_GOING} AND a.id=?", (t0 - ATTACH_WAIT, t0 - attachment_keep(), aid)))


def knowledge_line(value, what, limit):
    """A title or a source name: one line of 1 to `limit` characters, without control characters."""
    text = " ".join(CONTROL.sub(" ", value).split()) if isinstance(value, str) else ""
    if not 1 <= len(text) <= limit:
        raise ValueError(f"{what} must be one line of 1 to {limit} characters")
    return text


def knowledge_url(value):
    """An http or https address with a host, without a user name, a password or a fragment."""
    url = value.strip() if isinstance(value, str) else ""
    parts = urllib.parse.urlsplit(url)
    try:
        port_ok = parts.port is None or parts.port > 0
    except ValueError:
        port_ok = False
    if not 1 <= len(url) <= 2000 or CONTROL.search(url) or " " in url or parts.scheme not in ("http", "https") \
            or not parts.hostname or parts.username is not None or parts.password is not None or not port_ok:
        raise ValueError("url must be an http or https address of at most 2,000 characters, with a host and without a "
                         "user name or password")
    return urllib.parse.urlunsplit(parts._replace(fragment=""))


def public_address(host, port):
    """The address at which the hub reads a page. Every address of the host must be public: the hub never reads from
    its own machine, the local network, the tailnet or a metadata address."""
    import ipaddress
    import socket
    try:
        found = [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        raise Refusal(502, f"{host} has no address") from None
    for address in found:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_global or ip.is_multicast:
            raise Refusal(400, f"{host} is not a public host")
    if not found:
        raise Refusal(502, f"{host} has no address")
    return found[0]


PAGE_LIMIT = 2 * MIB        # the bytes of a page that the hub reads
PAGE_TIMEOUT = 10           # seconds for each connection and read; twice that for all of a fetch


def fetch_page(url):
    """GET one public page: http or https, at most 5 redirects and PAGE_LIMIT bytes. Each step connects to the
    address that public_address checked, so a name that changes its address meanwhile leads nowhere else.
    Returns (content type, body)."""
    import http.client
    import socket
    import ssl
    deadline = time.monotonic() + 2 * PAGE_TIMEOUT
    for _ in range(6):
        if time.monotonic() > deadline:
            raise Refusal(504, "the page did not arrive in time")
        parts = urllib.parse.urlsplit(url)
        https = parts.scheme == "https"
        port = parts.port or (443 if https else 80)
        address = public_address(parts.hostname, port)
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        conn = http.client.HTTPConnection(parts.hostname, port, timeout=PAGE_TIMEOUT)
        try:
            sock = socket.create_connection((address, port), timeout=PAGE_TIMEOUT)
            conn.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=parts.hostname) if https else sock
            target = urllib.parse.quote(urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, "")),
                                        safe="/?&=%:@!$'()*+,;~")
            conn.request("GET", target, headers={
                "Host": host if parts.port is None else f"{host}:{port}", "User-Agent": "Fleet-hub/1 (owner knowledge)",
                "Accept": "text/html, text/plain;q=0.9", "Accept-Encoding": "identity"})
            response = conn.getresponse()
            location = response.getheader("Location")
            if response.status in (301, 302, 303, 307, 308) and location:
                try:
                    url = knowledge_url(urllib.parse.urljoin(url, location))
                except ValueError:
                    raise Refusal(502, "the page redirects to an address that is not http or https") from None
                continue
            if response.status != 200:
                raise Refusal(502, f"the page answered with HTTP {response.status}")
            if (response.getheader("Content-Encoding") or "identity").lower() != "identity":
                raise Refusal(502, "the page came compressed")
            body = bytearray()
            while len(body) <= PAGE_LIMIT:
                if time.monotonic() > deadline:
                    raise Refusal(504, "the page did not arrive in time")
                chunk = response.read(65536)
                if not chunk:
                    break
                body += chunk
            if len(body) > PAGE_LIMIT:
                raise Refusal(413, f"the page is larger than {PAGE_LIMIT // MIB} MiB")
            return response.getheader("Content-Type") or "", bytes(body)
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise Refusal(502, f"the page could not be read: {e}"[:300]) from None
        finally:
            conn.close()
    raise Refusal(502, "the page redirects more than 5 times")


def page_text(page):
    """(title, text) of an HTML page: its readable text as plain Markdown (headings, paragraphs and list items),
    without scripts, styles, navigation, forms and other parts that are not content."""
    import html.parser

    class Reader(html.parser.HTMLParser):
        SKIP = {"script", "style", "noscript", "template", "svg", "canvas", "iframe", "object", "nav", "footer", "form",
                "button", "select", "textarea"}
        BLOCKS = {"p", "div", "section", "article", "main", "header", "aside", "blockquote", "table", "tr", "ul", "ol",
                  "dl", "dt", "dd", "figure", "figcaption", "hr", "pre", "h1", "h2", "h3", "h4", "h5", "h6"}

        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.out, self.title, self.skip, self.in_title, self.pre = [], [], 0, False, 0

        def handle_starttag(self, tag, attrs):
            self.in_title = self.in_title or tag == "title"
            if tag in self.SKIP:
                self.skip += 1
            elif self.skip:
                return
            elif tag == "li":
                self.out.append("\n- ")
            elif tag == "br":
                self.out.append("\n")
            elif tag in self.BLOCKS:
                self.pre += tag == "pre"
                self.out.append("\n\n" + ("#" * int(tag[1]) + " " if re.fullmatch(r"h[1-6]", tag) else ""))

        def handle_endtag(self, tag):
            self.in_title = self.in_title and tag != "title"
            if tag in self.SKIP:
                self.skip = max(0, self.skip - 1)
            elif not self.skip and tag in self.BLOCKS:
                self.pre = max(0, self.pre - (tag == "pre"))
                self.out.append("\n\n")

        def handle_data(self, data):
            if self.in_title:
                self.title.append(data)
            elif not self.skip:
                self.out.append(data if self.pre else re.sub(r"\s+", " ", data))

    reader = Reader()
    reader.feed(page)
    reader.close()
    lines = [line.strip() for line in "".join(reader.out).split("\n")]
    text = "\n".join(line for line in lines if line != "-" and not re.fullmatch(r"#+", line))
    title = " ".join(CONTROL.sub(" ", "".join(reader.title)).split())[:120]
    return title or None, re.sub(r"\n{3,}", "\n\n", text).strip()


def page_markdown(content_type, body):
    """(title, text) of a fetched page: the readable text of an HTML page, or a text page as it is."""
    kind = content_type.split(";", 1)[0].strip().lower()
    html_page = kind in ("text/html", "application/xhtml+xml")
    if not html_page and kind not in ("text/plain", "text/markdown"):
        raise Refusal(415, f"the page is {kind or 'of no known type'}, not HTML or text. Add it as a file instead.")
    found = re.search(r"charset=[\"']?([A-Za-z0-9_.:-]+)", content_type, re.I) or \
        (re.search(r"<meta[^>]+charset=[\"']?([A-Za-z0-9_.:-]+)", body[:4096].decode("ascii", "replace"), re.I)
         if html_page else None)
    try:
        text = body.decode(found.group(1) if found else "utf-8", "replace")
    except LookupError:
        text = body.decode("utf-8", "replace")
    return page_text(text) if html_page else (None, text)


def knowledge_readers(path, rev, strict=False):
    """Which agents will read this knowledge file, as search_knowledge decides it: the ones whose profile's
    "Knowledge files" section lists the path, and **every manager for a file of the owner's own**, because
    t_search_knowledge gives a manager every owner file whatever its profile says.

    It is here for the empty answer. A knowledge file that no profile lists and no manager reaches is a file that was
    written for nothing, and the owner cannot see that from the file: the Knowledge files section is in the profile,
    which is his own and which nothing else writes. So every add says who will read what it just wrote, at the moment
    he writes it, instead of leaving him to work it out from four profiles.

    strict: KitUnread for a profile that git does not give now (profile_knowledge_files), for a reader whose answer
    a check compares (a team plan's digest), in place of an agent that reads nothing."""
    owner_file = knowledge_scope(path) == "owner"
    return sorted(name for name in agents()
                  if (owner_file and role_of(name) == "manager") or
                  path in (agent_owner_knowledge(name, rev, strict=True) if strict else
                           agent_owner_knowledge(name, rev)))


def knowledge_add(path, content, attachment=None):
    """Commit one new owner knowledge file. A file of the same name is never replaced: the owner deletes it first.
    attachment: the id of the file he attached that this one was made of, for the commit message he reads."""
    rev = kit_revision(fresh=True)
    if not rev:
        raise Refusal(503, code="revision_unreadable")
    if git_blob(rev, path) is not None:
        raise Refusal(409, f"{path} exists already. Delete it first.")
    owner_file_unread(path)             # a file of this name that git did not give now is never written over
    files, _, in_all = KNOWLEDGE_LIMITS["owner"]
    owner = owner_catalog()
    if len(owner) >= files or sum(k["bytes"] for k in owner) + len(content) > in_all:
        raise Refusal(413, f"the owner's knowledge has room for {files} files and {in_all // MIB} MiB")
    said = f"Owner added {path}" + (f" from the file they attached (A-{attachment})" if attachment else "")
    commit = commit_kit_file(path, content, said)
    log("owner", f"added {path} in {commit[:12]}" + (f" from A-{attachment}" if attachment else ""))
    title, source = knowledge_heading(content.decode())
    # The profiles did not move with this commit, so `rev` reads the same ones that are current now.
    return {"path": path, "title": title, "scope": "owner", "bytes": len(content), "source": source, "commit": commit,
            "visibility": "agent", "anchors": [], "customer_visible": False,
            "read_by": knowledge_readers(path, rev)}


def knowledge_delete(path):
    """Commit the removal of one owner knowledge file. A file that a profile lists stays until the owner removes it
    there: the profile save would then refuse a file that is not in the catalog."""
    rev = kit_revision(fresh=True)
    if not rev:
        raise Refusal(503, code="revision_unreadable")
    if git_blob(rev, path) is None:
        owner_file_unread(path)
        raise Refusal(404, f"Couldn't find {path} in the project.")
    users = []
    for name in agents():                   # a profile that git does not give now may list the file
        try:
            if path in profile_knowledge_files(name, rev, strict=True):
                users.append(name)
        except KitUnread:
            raise Refusal(503, code="profile_unread", names={"agent": shown_role(name)}) from None
    if users:
        raise Refusal(409, f"the Knowledge files of {', '.join(users)} list {path}. Remove it there first.")
    commit = commit_kit_file(path, None, f"Owner deleted {path}")
    log("owner", f"deleted {path} in {commit[:12]}")
    return {"path": path, "deleted": True, "commit": commit}


def knowledge_replaced(path, before, text, search=True):
    """The new bytes of an owner knowledge file with this text, under its own title and its Source line ("changed" and
    today's date), with no write: knowledge_replace commits them, and a team plan of the manager's checks them first
    (owner API 1.214). Refused when the file has no title and Source lines to keep, when the text is the one it has,
    and when the owner's knowledge would have no room for it."""
    parts = before.decode("utf-8", "replace").split("\n\n", 2)
    if len(parts) < 3 or not parts[0].startswith("# ") or not parts[1].startswith("Source: "):
        raise Refusal(409, f"{path} has no title and Source lines to keep. Delete it, then add it again.")
    dated = re.fullmatch(r"Source: (.*) · [a-z]+ \d{4}-\d{2}-\d{2}", parts[1])
    source = dated.group(1) if dated else parts[1][len("Source: "):]
    content = knowledge_content(None, source, "changed", text, search=search,
                                heading=parts[0] + "\n\nSource: " + source + " · changed "
                                + time.strftime("%Y-%m-%d", time.gmtime()))
    if content.split(b"\n\n", 2)[2] == before.split(b"\n\n", 2)[2]:
        raise Refusal(409, f"{path} has this text already.")
    in_all = KNOWLEDGE_LIMITS["owner"][2]
    if sum(k["bytes"] for k in owner_catalog()) - len(before) + len(content) > in_all:
        raise Refusal(413, f"the owner's knowledge has room for {in_all // MIB} MiB")
    return content


def knowledge_replace(path, text):
    """Commit new text for one owner knowledge file, under its own title and its source: the same path in one commit,
    so every profile that lists it keeps it and nothing is deleted on the way. Its Source line then says "changed"
    and today's date (the owner's yes of 5 November 2026: "Edit stops the daily read"): his text stays, so a file kept
    from a page is no longer read again (PAGE_SOURCE matches only "fetched")."""
    rev = kit_revision(fresh=True)
    if not rev:
        raise Refusal(503, code="revision_unreadable")
    before = git_blob(rev, path)
    if before is None:
        owner_file_unread(path)
        raise Refusal(404, f"Couldn't find {path} in the project.")
    content = knowledge_replaced(path, before, text)
    commit = commit_kit_file(path, content, f"Owner changed {path}")
    log("owner", f"changed {path} in {commit[:12]}")
    title, source = knowledge_heading(content.decode())
    return {"path": path, "title": title, "scope": "owner", "bytes": len(content), "source": source, "commit": commit,
            "visibility": "agent", "anchors": [], "customer_visible": False,
            "read_by": knowledge_readers(path, rev)}


KNOWLEDGE_REFRESH = 24 * 3600       # seconds between two reads of the page of an owner file that came from a URL
KNOWLEDGE_LOOK = 15 * 60            # seconds between two looks for pages that are due
PAGE_SOURCE = re.compile(r"Source: (https?://\S+) · fetched \d{4}-\d{2}-\d{2}")


def refresh_page(entry):
    """Read the page of one owner knowledge file (Add URL) again. When its text changed, commit the new text in the
    same file, under its own title, with today's date. Returns the commit, or None for the same text and for a file
    that did not come from a page. The page is read outside the lock, as for Add URL. Raises Refusal or ValueError
    when the page or the file cannot change now: 503 knowledge_unread for a text that git does not give now, so that
    the next look reads it again and not the next day (refresh_knowledge)."""
    old = knowledge_text(entry)
    if old is None:                     # a file of the catalog, which git read as text: a read that failed
        raise Refusal(503, code="knowledge_unread")
    parts = old.split("\n\n", 2)
    found = PAGE_SOURCE.fullmatch(parts[1]) if len(parts) == 3 else None
    if not found:
        return None
    url = knowledge_url(found.group(1))
    _, text = page_markdown(*fetch_page(url))
    content = knowledge_content(entry["title"], url, "fetched", text)
    if content.decode().split("\n\n", 2)[2] == parts[2]:
        return None
    with kit_lock():                    # after an owner's write in its turn (KIT), never beside its git
        rev = kit_revision(fresh=True)
        before = git_blob(rev, entry["path"]) if rev else None
        if before is None:
            owner_file_unread(entry["path"])
            raise Refusal(404, f"Couldn't find {entry['path']} in the project.")     # the owner deleted it meanwhile
        in_all = KNOWLEDGE_LIMITS["owner"][2]
        if sum(k["bytes"] for k in owner_catalog()) - len(before) + len(content) > in_all:
            raise Refusal(413, f"the owner's knowledge has room for {in_all // MIB} MiB")
        commit = commit_kit_file(entry["path"], content, f"Hub refreshed {entry['path']} from its page")
        log("hub", f"refreshed {entry['path']} from its page in {commit[:12]}")
    return commit


def page_sourced(entry):
    """True for an owner knowledge file whose Source line (knowledge_heading) is a web address. Add URL makes such a
    file, and while it is as the page gave it (PAGE_SOURCE), refresh_knowledge takes the page's new text each day with
    no step of the owner, so whoever can change the page writes the file. A file that the owner changed keeps its
    Source line and counts too. A reviewer gets no such file (reviewer_knowledge, helper_knowledge)."""
    return entry["scope"] == "owner" and (entry.get("source") or "").startswith(("http://", "https://"))


def refresh_knowledge(t0):
    """Read the page of each owner knowledge file that came from a URL again once a day (refresh_page). The first look
    at a file starts its day. A page that cannot be read, or that cannot be kept, keeps the file's last text, and the
    hub tries again the next day; when the hub checkout cannot commit now (409, 503), or git's fetch or push failed
    (KitFault), it tries again at the next look."""
    for entry in knowledge_entries():
        if not page_sourced(entry):
            continue
        key = "knowledge_read:" + entry["path"]
        with LOCK:
            last = kv_get(key)
            if last is None:
                kv_set(key, t0)
        if last is None or t0 - float(last) < KNOWLEDGE_REFRESH:
            continue
        try:
            refresh_page(entry)
        except KitFault as e:           # the page's new text waits for git, not for the next day
            with LOCK:
                log("hub", f"kept {entry['path']} for now: the new text of its page did not reach the configuration "
                           f"ref ({e}); the next look tries again")
            continue
        except (Refusal, ValueError) as e:
            with LOCK:
                log("hub", f"kept {entry['path']}: its page was not read again ({e})")
            if getattr(e, "status", None) in (409, 503):
                continue
        with LOCK:
            kv_set(key, t0)


def knowledge_refresher():
    """The hub's own loop for the pages of the owner's knowledge, and for the summaries that the knowledge index has
    not got yet (ask_for_summaries): one look every KNOWLEDGE_LOOK seconds."""
    while True:
        time.sleep(KNOWLEDGE_LOOK)
        settle_owner_knowledge(start=False)     # R15: an owner file that a start could not move off the ref yet
        try:
            refresh_knowledge(now())
        except Exception:
            print_fault()
        try:
            ask_for_summaries()
        except Exception:
            print_fault()


def task_artifacts(task):
    """Read only named, checked output files: of the hub's store for a task folder that it keeps (R15), with the git
    blob id of each file's bytes as its `commit`, which changes with the file; else from one immutable Git commit of
    the configuration ref, a folder of before R15."""
    if task["accepted"] != 1:
        raise ArtifactError(409, "the requester has not accepted this result")
    text = task["where_"] or ""
    if secret_hit(text):
        raise ArtifactError(422, code="login_not_shown")
    pattern = r"(?<![A-Za-z0-9_./-])(outputs/[A-Za-z0-9_./-]+\.(?:png|jpe?g|txt|md|json|csv))(?=$|[^A-Za-z0-9_./-])"
    paths = sorted(set(re.findall(pattern, text, re.I)))
    paths = [p for p in paths if all(x not in ("", ".", "..") for x in p.split("/"))]
    if len(paths) > 16:
        raise ArtifactError(413, "too many output references")
    if not paths:
        return []
    repo = CFG.get("artifact_repo", CODE_DIR)

    def git(*args):
        try:
            return subprocess.run([*GIT_PLAIN, "-C", repo, *args], check=True, capture_output=True,
                                  timeout=5, env=git_who_env()).stdout
        except (OSError, subprocess.SubprocessError):
            raise ArtifactError(503, "committed output is unavailable") from None

    commit, stored = None, {}
    result = []
    for path in paths:
        folder = TASK_FOLDER.match(path)
        tid = int(folder.group(1)) if folder and path.startswith(folder.group(0) + "/") else None
        if tid is not None and tid not in stored:
            # a file of the mark `lost` (outputs_not_copied) has no bytes on this hub: it is no artifact, as a file
            # that the task did not send is not, and not a fault of the list for good (the R15 validator's round 2)
            stored[tid] = (outputs_rows(tid), outputs_lost(tid)) if outputs_stored(tid) else None
        rows, lost = stored.get(tid) or (None, ())
        if rows is not None:
            if path not in rows or path in lost:
                continue
            sha, size = rows[path]
            ext = path.rsplit(".", 1)[1].lower()
            mime = "image/png" if ext == "png" else "image/jpeg" if ext in ("jpg", "jpeg") else "text/plain"
            if size > (8 * 1024 * 1024 if mime.startswith("image/") else 256 * 1024):
                raise ArtifactError(413, "output is too large to display")
            try:
                content = blob_bytes(sha, OUTPUTS_FILE_MAX)
            except BlobFault:
                raise ArtifactError(503, "committed output is unavailable") from None
            at = git_blob_id(content)
        else:
            if commit is None:
                commit = git("rev-parse", "HEAD").decode("ascii").strip()
            entry = git("ls-tree", "-z", commit, "--", path)
            if not entry:
                continue
            meta, found = entry.rstrip(b"\0").split(b"\t", 1)
            mode, kind, oid = meta.decode("ascii").split()
            if mode not in ("100644", "100755") or kind != "blob" or found.decode() != path:
                continue
            ext = path.rsplit(".", 1)[1].lower()
            mime = "image/png" if ext == "png" else "image/jpeg" if ext in ("jpg", "jpeg") else "text/plain"
            size = int(git("cat-file", "-s", oid))
            if size > (8 * 1024 * 1024 if mime.startswith("image/") else 256 * 1024):
                raise ArtifactError(413, "output is too large to display")
            content, at = git("cat-file", "blob", oid), commit
        if mime == "image/png" and not content.startswith(b"\x89PNG\r\n\x1a\n"):
            continue
        if mime == "image/jpeg" and not content.startswith(b"\xff\xd8\xff"):
            continue
        if mime == "text/plain":
            try:
                plain = content.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if "\0" in plain:
                continue
            if secret_hit(plain):
                raise ArtifactError(422, code="login_not_shown")
        result.append(dict(path=path, commit=at, sha256=hashlib.sha256(content).hexdigest(),
                           bytes=len(content), mime=mime, content=content))
    return result

LINE_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")     # keeps new lines and tabs


def text_field(value, limit, lines=True, sent_cut=False):
    """One text of a session record, masked and cut where no login can be cut in two. sent_cut: a field of open words
    that the helper cuts at this same limit before it sends it (threads.clip, acp_runner), with no such rule; such a
    text that arrives at its limit loses the run that it ends in (without_last_run), whatever its length, so the
    session records keep no part of a login. An id is never cut so, and comes as it is."""
    raw = str(value if value is not None else "")
    text = LINE_CONTROL.sub(" ", raw) if lines else " ".join(CONTROL.sub(" ", raw).split())
    if sent_cut and len(raw) == limit:
        text = without_last_run(text) + "…"
    text = mask_secrets(text)
    return text if len(text) <= limit else cut_whole(text, limit - 1) + "…"


def clean_record(e):
    """Rebuild one helper thread record from an allowlist: (seq, ts, type, data), or None to skip it."""
    if not isinstance(e, dict):
        return None
    seq, ts, kind = e.get("seq"), e.get("ts"), e.get("type")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        return None
    if not isinstance(ts, (int, float)) or isinstance(ts, bool) or not math.isfinite(ts) or not 0 < ts < now() + 3600:
        ts = None
    if kind == "session":
        d = {"runtime": text_field(e.get("runtime"), 20, False), "session_id": text_field(e.get("session_id"), 80, False)}
    elif kind in ("agent_message", "user_message", "agent_thought"):
        d = {"text": text_field(e.get("text"), 2000 if kind == "agent_thought" else 4000, sent_cut=True)}
    elif kind in ("tool_call", "tool_call_update"):
        if not isinstance(e.get("tool_call_id"), str) or not e["tool_call_id"].strip() or \
                e.get("status") not in ("pending", "in_progress", "completed", "failed"):
            return None
        d = {"tool_call_id": text_field(e["tool_call_id"], 300, False), "status": e["status"]}    # child ids nest
        if kind == "tool_call":
            if e.get("kind") not in TOOL_KINDS:
                return None
            d.update(title=text_field(e.get("title"), 300, False, sent_cut=True), kind=e["kind"],
                     server=text_field(e["server"], 60, False) if isinstance(e.get("server"), str) else None)
            d = page_read_record(d)
            changes = [c for c in e.get("changes") or [] if isinstance(c, dict) and isinstance(c.get("path"), str)
                       and c["path"].strip() and c.get("action") in ("add", "modify", "delete", "move")] \
                if isinstance(e.get("changes"), list) and e["kind"] in ("edit", "delete", "move") else []
            if changes:         # paths and line counts only, never file text
                d["changes"] = [{"path": text_field(c["path"], 300, False), "action": c["action"],
                                 "added": line_number(c.get("added")), "removed": line_number(c.get("removed"))}
                                for c in changes[:50]]
            if isinstance(e.get("subagent"), dict) and isinstance(e["subagent"].get("name"), str):
                d["subagent"] = {"name": text_field(e["subagent"]["name"], 100, False, sent_cut=True)}
            if isinstance(e.get("says"), str) and e["says"].strip():   # owner API 1.148: the agent's own line of it
                d["says"] = text_field(e["says"], DOING_TEXT, False, sent_cut=True)
        else:
            d["interrupted"] = e.get("interrupted") is True
            if e.get("background") is True:     # plan C1: it runs on after its result, until its own end notice
                d["background"] = True
        locations = [x["path"] for x in e.get("locations") or [] if isinstance(x, dict) and isinstance(x.get("path"), str)
                     and x["path"].strip()] if isinstance(e.get("locations"), list) else []
        if locations:
            d["locations"] = [{"path": text_field(path, 300, False)} for path in locations[:20]]
        if isinstance(e.get("output"), str) and e["output"].strip():
            d["output"] = text_field(e["output"], 800, sent_cut=True)
    elif kind == "model":           # owner API 1.9: requested by the helper, and as the runtime's own transcript says
        d = {k: e[k] if isinstance(e.get(k), str) and (EFFORT_NAME if "effort" in k else MODEL_NAME).fullmatch(e[k])
             else None for k in ("requested_model", "requested_effort", "model", "effort")}
    elif kind == "plan":
        entries = e.get("entries") if isinstance(e.get("entries"), list) else []
        d = {"entries": [{"content": text_field(x.get("content"), 300, False, sent_cut=True),
                          "status": x.get("status") if x.get("status") in ("pending", "in_progress", "completed") else "pending"}
                         for x in entries[:50] if isinstance(x, dict)]}
    elif kind == "result":
        if e.get("stop_reason") not in ("end_turn", "cancelled", "max_tokens", "refusal", "error"):
            return None
        d = {"stop_reason": e["stop_reason"]}
    elif kind == "error":
        reset = e.get("resets_at")
        d = {"code": re.sub(r"[^a-z_]", "", str(e.get("code") or "error").lower())[:40] or "error",
             "message": text_field(e.get("message"), 500, sent_cut=True), "retryable": e.get("retryable") is True,
             "resets_at": float(reset) if isinstance(reset, (int, float)) and not isinstance(reset, bool)
             and math.isfinite(reset) and reset > 0 else None}
    else:
        return None
    if isinstance(e.get("parent"), str) and e["parent"].strip():
        d["parent"] = text_field(e["parent"], 300, False)    # a record written inside a subagent
    return seq, ts, kind, d


def line_number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10 ** 9 else None


# ---------------------------------------------------------------- machines (owner API 1.2)

MACHINE_STALE = 600                                 # seconds after which a machine reading is stale
UPDATE_STATES = ("requested", "waiting_idle", "updating", "failed")
# \Z and not $: `$` also matches before a final newline, so with .match "worker\n" passed every check that uses it.
AGENT_NAME = re.compile(r"^[a-z][a-z0-9-]{1,30}\Z")
# Never an agent's name: the owner and the hub sign their own messages, records and log lines with these.
RESERVED_AGENT_NAMES = ("owner", "hub")
# The OS user an agent keeps on a Linux server after a rename (team.json "user"): the fleet-<name> of the name it
# had when it was installed, at most 32 characters, as hubsetup.agent_user makes one.
AGENT_OS_USER = re.compile(r"fleet-[a-z][a-z0-9-]{1,25}")
# \Z here too (Door's `$` triage of 3 December 2026): with .match, "root\n" and "<commit>\n" passed validate_status,
# validate_team and ui_team_reload. No caller needs a final newline: git_kit strips its output, and the helper's
# reports, ui_team_access and the join strip or check their values with fullmatch first.
SSH_USER = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}\Z")
REVISION = re.compile(r"^[0-9a-f]{7,40}\Z")
_revision_cache = {"at": 0.0, "value": None, "folder": None}       # kit_revision's last reading, and of which checkout
_revision_turn = threading.Lock()       # kit_revision's count of readings begun and kept; held for no read


def kit_dir():
    team = CFG.get("team_path") or os.path.join(CODE_DIR, "team.json")
    return os.path.dirname(os.path.abspath(team))


def git_syncs():
    """The setting with which git forces what it writes for itself to the disk (sync_path, hub/kit.py). A git before
    2.36 passes over core.fsync with no word (Ubuntu 22.04 has 2.34): it has an older name, for its objects alone, and
    a later git prints a warning at each call that gives that one. The git that is asked is the one of the hub's calls,
    from the system's folders (CODE_PATH, which a later part of the hub sets)."""
    try:
        said = subprocess.run(["git", "--version"], capture_output=True, text=True, timeout=30,
                              stdin=subprocess.DEVNULL, env={"PATH": "/usr/local/bin:/usr/bin:/bin"}).stdout
    except (OSError, subprocess.SubprocessError):
        said = ""
    found = re.search(r"(\d+)\.(\d+)", said)
    old = found and tuple(int(n) for n in found.groups()) < (2, 36)
    return "core.fsyncObjectFiles=true" if old else "core.fsync=all"


GIT_SYNCS = git_syncs()
# The settings of each git call of the hub's (git_kit, git_plain_run, git_who and the clones of its commit work),
# over every gitconfig: no hook runs (a hooks path or a template's hooks: a pre-commit hook added files to the index
# and prepare-commit-msg a Fleet-Given line to the message of a commit that the hub marks as its own), no fsmonitor
# program runs, and no signing makes a commit or a push ask or fail (Door's readers of rounds 13 and 14; push.gpgSign:
# reader 2 of 80b8964ed, SHOULD 1). No automatic gc or maintenance runs after a fetch, a merge or a commit (its
# gc.recentObjectsHook is a program of the repository's config), and no core.alternateRefsCommand runs at a fetch,
# which reads the refs of an alternate of the checkout's objects (both readers of 80b8964ed): the hub packs its
# checkout and its bare origin itself (kit_pack_later).
# The rule that these settings keep is the one of SECURITY.md: no gitconfig of the hub's OS user (its ~/.gitconfig,
# ~/.config/git/) changes what the hub's git runs or writes. The checkout's own config (.git/config) and the bare
# origin's are outside it: a party that can write them can write the checkout, the origin and the hub's records too,
# which changes what the hub runs in any case, and git runs programs of that config that no setting turns off
# (remote.origin.uploadpack at each fetch, a filter driver, an include). These settings turn off there too what costs
# nothing to turn off, so that such a program runs at fewer of the hub's calls; the hub still fetches with the
# checkout's remote.origin.uploadpack.
GIT_OWN_SETTINGS = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=", "-c", "commit.gpgSign=false",
                    "-c", "push.gpgSign=false",
                    "-c", "log.showSignature=false",    # no gpg lines in a -z read (my reader of rounds 15 and 16)
                    "-c", "core.attributesFile=/dev/null",  # read even with no gitconfig (Door's readers, r17-18)
                    "-c", GIT_SYNCS,
                    "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "core.alternateRefsCommand=true")
# git's own objects for a read with no git_kit (no ref of `git replace` in the checkout gives another: Door, round 10),
# with the hub's own settings, and env=git_who_env() at each call (my reader of rounds 15 and 16)
GIT_PLAIN = ("git", "--no-replace-objects", *GIT_OWN_SETTINGS)


def git_who(name, mail):
    """The -c settings of one commit of the hub's: its author and its committer are `name` and `mail`. git takes
    author.* and committer.* over user.*, so with user.* alone an author.email in the gitconfig of the hub's own OS
    user, which a session of that user can write, changed the author of every commit of the hub's: an agent's write
    could carry the owner's mail (owner@fleet.invalid), the owner's gift the restore's (Release's readers of round
    12). Each commit of the hub's takes them: commit_kit_file, kit_restore and undo_kit_push; and GIT_OWN_SETTINGS."""
    return [*GIT_OWN_SETTINGS, *(arg for key in ("user", "author", "committer")
                                 for arg in ("-c", f"{key}.name={name}", "-c", f"{key}.email={mail}"))]


GIT_WHO_VARIABLES = frozenset({"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
                               "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
                               "GIT_CONFIG_NOSYSTEM", "GIT_TEMPLATE_DIR", "GIT_EXEC_PATH", "GIT_DIR", "GIT_WORK_TREE",
                               "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                               # the folder of the config, the refs and the objects, under `git -C` too: its
                               # remote.origin.uploadpack ran at the hub's fetch (reader 2, 3 December)
                               "GIT_COMMON_DIR",
                               # a namespace, which the local transport keeps: the hub's fetch read
                               # refs/namespaces/<name>/refs/heads/<branch> as the origin's ref; and other parents of a
                               # commit than its own, which outside_commits and merge-base read (reader 1 of 80b8964ed)
                               "GIT_NAMESPACE", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE"})
GIT_CONFIG_PAIR = re.compile(r"GIT_CONFIG_(?:KEY|VALUE)_\d+")


def git_who_env():
    """The environment of each git call of the hub's (git_kit, git_plain_run, its commit work): the hub's own, with
    none of git's variables of a name or a mail, which win over each -c of git_who, of a setting (GIT_CONFIG_PARAMETERS,
    GIT_CONFIG_COUNT with its GIT_CONFIG_KEY_n and GIT_CONFIG_VALUE_n: my reader of round 14), of a template or of the
    folders that git works in; and a gitconfig that only the hub writes: none (GIT_CONFIG_GLOBAL is the null device,
    GIT_CONFIG_NOSYSTEM). The gitconfig of the hub's own OS user, which a session of that user can write, set hooks,
    a template, an fsmonitor program, signing and url.insteadOf for the hub's fetches and pushes (Door's readers of
    rounds 13 and 14). The origin of the hub's checkout is a path of the hub's machine (the installer's form), an
    address over ssh with what the address and ssh's defaults give (ssh -F /dev/null, or a GIT_SSH_COMMAND that the
    hub's own service sets), or an https address that needs no credential: an https origin with a credential helper
    is not supported (SECURITY.md); GIT_TERMINAL_PROMPT=0, as hub.sh sets it."""
    env = {k: v for k, v in os.environ.items() if k not in GIT_WHO_VARIABLES and not GIT_CONFIG_PAIR.fullmatch(k)}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")     # as hub.sh does
    env["GIT_NO_LAZY_FETCH"] = "1"      # no object that a repository lacks comes from a promisor remote of its config,
    #                                     whose remote.<name>.uploadpack is a program (reader 1 of 80b8964ed, M2)
    env["PATH"] = CODE_PATH     # git, and what git runs (ssh, sh), from the system's folders (Door's readers, r17-18)
    if "GIT_SSH_COMMAND" not in env and "GIT_SSH" not in env:
        # ssh with no configuration file of the hub's OS user, which a session of that user can write: no ProxyCommand,
        # LocalCommand or Match exec runs at the hub's fetch or push (Door's readers of rounds 15 and 16). A
        # GIT_SSH_COMMAND that the hub's own service sets stays.
        env["GIT_SSH_COMMAND"] = f"ssh -F {os.devnull}"
    # safe.directory for the hub's checkout, at the command's own scope (the one that git reads it from beside the
    # global and system files, which are none now): a checkout of another owner than the one that runs the hub
    # reads as dubious, as before only through a gitconfig (my reader of rounds 15 and 16)
    env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0=kit_dir())
    return env


# A push to a repository that is a path of this machine runs that repository's own hooks in a receive-pack that git
# starts with none of the pusher's -c settings (the local transport drops GIT_CONFIG_PARAMETERS): the hub's own push
# to such a repository names a receive-pack with no hooks (Door's readers of rounds 17 and 18), that runs no
# core.alternateRefsCommand of the repository's config for an alternate of its objects, and that never writes the work
# tree of a repository that is no bare one (receive.denyCurrentBranch=updateInstead runs its core.fsmonitor and its
# filters): refuse (reader 2 of the rebase onto main of 3 December, MUST 1 and SHOULD 2: the restore and the
# set-forward push so). It starts no automatic gc of the repository after the push (receive.autogc: `git maintenance
# run --auto`, or `git gc --auto` of an older git, runs the gc.recentObjectsHook of the repository's config), and it
# fetches no object that the repository lacks from a promisor remote of that config (GIT_NO_LAZY_FETCH, in the
# command itself, so that it holds whatever the transport passes on: its remote.<name>.uploadpack ran at the parse of
# the ref's old tip): both readers of 80b8964ed. Not over ssh: a host such as a git service takes git-receive-pack
# alone, and its hooks are its own.
GIT_RECEIVE_PACK = (f"--receive-pack=GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c {GIT_SYNCS} "
                    "-c core.alternateRefsCommand=true -c receive.denyCurrentBranch=refuse -c receive.autogc=false "
                    "receive-pack")


def git_local_url(url):
    """True for an address that git reaches on this machine: a path, or file://. An address with "://", or with a
    colon before its first slash (scp's form, host:repo.git), is another machine's."""
    url = str(url or "")
    colon, slash = url.find(":"), url.find("/")
    return url.startswith("file://") or not ("://" in url or colon > 0 and (slash < 0 or colon < slash))


def git_receive_pack(url):
    """[GIT_RECEIVE_PACK] for a push to `url` on this machine, else []."""
    return [GIT_RECEIVE_PACK] if git_local_url(url) else []


def git_push_guarded(argv):
    """`argv` of git with GIT_RECEIVE_PACK after its `push`, for a push to an address on this machine (its first
    argument that is no option)."""
    if "push" not in argv:
        return argv
    at = argv.index("push") + 1
    url = next((a for a in argv[at:] if not a.startswith("-")), "")
    return [*argv[:at], *git_receive_pack(url), *argv[at:]]


def release_run(argv, timeout=None, cwd=None, input=None, env=None):
    """releases.Update's runner (`run=`), as releases._run: `input` on the standard input, `env` added, the command in
    a process group of its own, which its `timeout` ends whole, with releases.TIMED_OUT in its words (timed_out). A git
    command takes the hub's own settings (GIT_OWN_SETTINGS) and environment (git_who_env, with `env` over it): the
    release run's clone, checkout, merge, fetch and push, and lifecycle.take's move under it, read the gitconfig of the
    hub's OS user and ran its hooks (my reader of rounds 15 and 16; Door's readers of rounds 15 and 16, MUST 1). A check
    (selftest.py, fleet.py verify) runs as releases._run runs it, with `env` and three more over the service's own
    environment: no gitconfig of the hub's user (GIT_CONFIG_GLOBAL, GIT_CONFIG_NOSYSTEM) and no prompt; it keeps the
    service's PATH, whose first folder is the user's own (~/.local/bin). The hub's environment gives the merge its
    author and committer now (no gitconfig of the hub's user reaches it); Release's own piece in releases.py, which is
    not on main yet, pins them in the merge itself and compares its tree."""
    timeout = releases.GIT_WAIT if timeout is None else timeout
    if list(argv[:1]) != ["git"]:
        # a check (selftest.py, fleet.py verify) runs git too (verify's git status): no gitconfig of the hub's user,
        # and no prompt, for it either (Door's readers of rounds 17 and 18: an fsmonitor there ran at each release run)
        return releases._run(argv, timeout=timeout, cwd=cwd, input=input,
                             env={**(env or {}), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                                  "GIT_TERMINAL_PROMPT": "0"})
    argv = git_push_guarded(["git", *GIT_OWN_SETTINGS, *argv[1:]])
    try:
        proc = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                                env={**git_who_env(), **(env or {}), "GIT_NO_REPLACE_OBJECTS": "1"},
                                start_new_session=True)
    except (OSError, subprocess.SubprocessError) as e:
        return 1, "", str(e)[:300]
    try:
        out, err = proc.communicate(input, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            pass                    # a process that left the group holds the output: the step ends all the same
        return 1, "", f"git {releases.TIMED_OUT} {timeout} seconds"
    return proc.returncode, (out or "").strip(), (err or "").strip()


def git_plain_run(argv, timeout=20, cwd=None):
    """lifecycle's runner (lifecycle._run) for the hub's own calls of lifecycle's git code (may_take, keep_floor,
    restore_folded): the same, with git's own objects (GIT_NO_REPLACE_OBJECTS), as git_kit (Door's readers of round
    11), and a name that is not UTF-8 read with surrogateescape, as lifecycle._run (my reader of round 12); with the
    hub's own settings and environment (GIT_OWN_SETTINGS, git_who_env: Door's readers of rounds 13 and 14)."""
    if argv[:1] == ["git"]:
        argv = ["git", *GIT_OWN_SETTINGS, *argv[1:]]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, errors="surrogateescape", timeout=timeout, cwd=cwd,
                           stdin=subprocess.DEVNULL, env={**git_who_env(), "GIT_NO_REPLACE_OBJECTS": "1"})
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, "", str(e)


def git_kit(*args, timeout=30, folder=None, errors="strict", raw=False):
    """(exit code, output, errors) of one git command in the hub checkout. errors: "surrogateescape" for a read of text
    that another writer can set (a message, a file name), which need not be UTF-8: a strict read raised and stopped
    each write (Door's readers of round 7). git's own objects, as lifecycle.skill_rows reads: a ref of `git replace` in
    the checkout gives no commit another author or message (Door's readers of round 8). The hub's own settings and
    environment (GIT_OWN_SETTINGS, git_who_env): no gitconfig of the hub's OS user moves its fetches and pushes, or
    runs a hook or a program at them (Door's readers of rounds 13 and 14). raw: the output as git wrote it, for a read
    with -z of text that another writer can set. Python's text mode makes a line end of a carriage return, and the
    strip takes what stands at the ends."""
    try:
        r = subprocess.run(["git", *GIT_OWN_SETTINGS, "-C", folder or kit_dir(), *args], capture_output=True,
                           timeout=timeout, stdin=subprocess.DEVNULL, text=not raw, errors=None if raw else errors,
                           env={**git_who_env(), "GIT_NO_REPLACE_OBJECTS": "1"})
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, "", str(e)
    if raw:
        return r.returncode, r.stdout.decode("utf-8", errors), r.stderr.decode("utf-8", "replace").strip()
    return r.returncode, r.stdout.strip(), r.stderr.strip()


CONFIG_BRANCH = "config"     # the configuration ref: the hub writes it, and nothing else does
CODE_BRANCH = "main"         # the code ref: the developers push it, and the hub never writes it
BRANCH_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}\Z")


def config_branch():
    """The branch that the hub checkout is on: its configuration ref (CONFIG_BRANCH after the split of 2026-10-17).
    The hub writes this ref and no other, so a push to the code branch can never put origin ahead of the hub and
    refuse an owner write. A detached checkout has no branch, and the hub then writes nothing."""
    if not (os.environ.get("GIT_DIR") or os.environ.get("GIT_COMMON_DIR")):
        try:                            # the checkout's HEAD file, as git reads it: no git process for the common case
            with open(os.path.join(kit_dir(), ".git", "HEAD"), encoding="ascii") as f:
                head = f.read().strip()
            name = head[len("ref: refs/heads/"):] if head.startswith("ref: refs/heads/") else None
            if name and BRANCH_NAME.match(name) and ".." not in name and "//" not in name:
                return name
        except (OSError, ValueError):
            pass
    code, out, _ = git_kit("symbolic-ref", "--quiet", "HEAD")          # in full: lifecycle.checkout_branch says why
    out = out[len("refs/heads/"):] if out.startswith("refs/heads/") else ""
    return out if code == 0 and BRANCH_NAME.match(out) else None


def config_ref():
    """The branch that the hub writes: its configuration ref, checked. A detached checkout is none, and a checkout
    put back on the code branch while origin has the configuration ref is none either, so that the hub can never
    push the owner's change to the branch that the developers hold. Call it after a fetch."""
    branch = config_branch()
    if not branch:
        raise Refusal(409, "Founderizer can’t determine which version of the settings to use.")
    if branch == CODE_BRANCH and git_kit("rev-parse", "--verify", "--quiet",
                                         f"refs/remotes/origin/{CONFIG_BRANCH}")[0] == 0:
        raise Refusal(409, f"the hub checkout is on {CODE_BRANCH}, which the developers push, while origin has "
                           f"{CONFIG_BRANCH}: put the checkout on it with config-ref.sh")
    return branch


COMMIT_ID = re.compile(r"[0-9a-f]{40}")        # a whole commit id of SHA-1, which names one commit for ever


def head_commit(folder):
    """`git rev-parse HEAD` of the checkout `folder`, read from its files with no git process, or None where they do
    not say it plainly. kit_revision asks git for a None.

    It reads only the common case: a checkout of its own (.git a folder) whose HEAD is a commit or a branch of
    refs/heads/, and that branch's loose file or, when it has none, its line in packed-refs, which is where git looks
    too. Git replaces each of these files whole (a lock file, then a rename), so a read gives the commit before a move
    or the one after it, never a part of either. Everything else is None: a worktree or a submodule (.git a file),
    refs in reftable, a branch whose file names another ref, an id of SHA-256, a branch that has no commit, and a
    GIT_DIR or GIT_COMMON_DIR in the environment, which `git -C` would follow.

    Why: kit_revision(fresh=True) runs under LOCK in many places, and a git process there is a wait for every other
    request. On 18 November 2026 one capacity read of the owner's hub ran git 37 times under LOCK (lane "Git reads
    outside the lock")."""
    if os.environ.get("GIT_DIR") or os.environ.get("GIT_COMMON_DIR"):
        return None
    base = os.path.join(folder, ".git")
    try:
        if not os.path.isdir(base) or os.path.exists(os.path.join(base, "reftable")):
            return None
        with open(os.path.join(base, "HEAD"), encoding="ascii") as f:
            head = f.read().strip()
        if COMMIT_ID.fullmatch(head):
            return head                                 # a checkout on no branch
        ref = head[len("ref: "):] if head.startswith("ref: refs/heads/") else ""
        if not ref or not BRANCH_NAME.fullmatch(ref[len("refs/heads/"):]) or ".." in ref or "//" in ref:
            return None
        try:
            with open(os.path.join(base, *ref.split("/")), encoding="ascii") as f:
                loose = f.read().strip()
        except FileNotFoundError:
            loose = None
        if loose is not None:
            return loose if COMMIT_ID.fullmatch(loose) else None
        with open(os.path.join(base, "packed-refs"), encoding="ascii") as f:
            for line in f:
                commit, _, name = line.rstrip("\n").partition(" ")
                if name == ref:
                    return commit if COMMIT_ID.fullmatch(commit) else None
    except (OSError, ValueError):
        return None
    return None


def kit_revision(fresh=False):
    """The hub checkout's commit on the configuration ref: the revision that every worker should run. A reading is
    kept for 30 seconds, and only for the checkout it was read from: kit_dir follows CFG, and a reading of another
    checkout gave a commit that this one does not have (a test that read its own kit, then the vault page's). A
    reading comes from the checkout's files where they say it (head_commit), so that a fresh one under LOCK starts no
    process; git answers the rest.

    A new reading gives its caller its own value, and is kept only when no reading that began after it is kept
    already: a read without LOCK (kit_reads_ahead) can end after a writer's read under LOCK that began later, and its
    older commit then reached that writer, or stood in the cache for 30 seconds after the checkout had moved."""
    t0, folder = now(), kit_dir()
    if fresh or t0 - _revision_cache["at"] > 30 or _revision_cache.get("folder") != folder:
        with _revision_turn:
            _revision_cache["begun"] = turn = _revision_cache.get("begun", 0) + 1
        out = head_commit(folder)
        if out is None:
            code, out, _ = git_kit("rev-parse", "HEAD", folder=folder)
            out = out if code == 0 else None
        value = out if out and REVISION.match(out) else None
        with _revision_turn:
            if turn > _revision_cache.get("kept", 0):
                _revision_cache.update(at=t0, value=value, folder=folder, kept=turn)
        return value
    return _revision_cache["value"]


# **The hub's own word on what a machine runs** (the design "Only the hub's own commits steer a machine", Release, 28
# November 2026, P1 and P4): a helper follows exactly `config_head`, never the tip of origin's configuration ref, which
# any writer of the bare repository moves; and before it starts a task it compares its checkout's steering files with
# `steering`, because the agent's own session can write that checkout. Both are new fields: a helper before them reads
# neither, and keeps its rule of before.
CONFIG_HEAD = "config_head"         # in a task's start event (its extra), and in the status answers of both services
STEERING = "steering"               # in a task's start event only: {path: SHA-256, or null for no file} at config_head


def config_head():
    """The commit at the hub checkout's HEAD now: the tip of the configuration ref that the hub itself runs and serves.
    Read at each call (kit_revision fresh), never the reading of up to 30 seconds before, so a write that the hub
    made a moment ago is in it. head_commit reads git's own files, and git replaces each of them whole (a lock file,
    then a rename), so a read during a write gives the commit before the move or the one after it, never a part of
    either; git answers where those files do not say it plainly. None when neither gives a whole commit id: the answer
    then has no field, and a helper keeps its rule of before for that one follow."""
    head = kit_revision(fresh=True)
    return head if head and COMMIT_ID.fullmatch(head) else None


# **A machine that slept through a change of the release keys** (28 December 2026). A checkout checks each release with
# the keys of the release that it runs (lifecycle.may_take), so one that slept knows no key of the newest release and
# refuses it at each try, for good. The last release that a key it knows signed brings the new keys: the hub names that
# commit to it first, and its own tip once the machine reports that it runs it. The machine's code is of the day that it
# fell asleep, so only the hub's word can bring it there, in the two fields that such a machine reads: `config_head`
# (its task starts, its server service) and the `desired_revision` of an update. It is a name only: the machine's own
# check decides each move, as before.
RELEASE_BLOBS = collections.OrderedDict()   # {(checkout, commit): git's id of its release.json, "" for none}
KEY_STEPS = collections.OrderedDict()       # {(checkout, a machine's revision, the id of the tip's release.json): the
#                                             commit that it takes first, or None}
FLOOR_COMMITS = collections.OrderedDict()   # {(checkout, a floor's release, the hub's commit): what floor_commit found}
NAMED_COMMITS = collections.OrderedDict()   # {(checkout, kind, name): (what machine_commit read, the commit it named)}
NAMED_KEPT = 1024
NAMED_LOCK = threading.Lock()               # the four above


def named_keep(kept, key, value):
    with NAMED_LOCK:
        kept[key] = value
        kept.move_to_end(key)
        while len(kept) > NAMED_KEPT:
            kept.popitem(last=False)
    return value


def release_blob(rev):
    """git's id of the release.json at commit `rev`, "" when it has none, None when git gives no such commit now."""
    key = (kit_dir(), rev)
    with NAMED_LOCK:
        if key in RELEASE_BLOBS:
            return RELEASE_BLOBS[key]
    code, out, _ = git_kit("ls-tree", rev, "--", lifecycle.RELEASE_FILE)
    return None if code != 0 else named_keep(RELEASE_BLOBS, key, out.split()[2] if out.strip() else "")


def machine_step(rev, head):
    """The commit that a machine at `rev` takes before `head` (lifecycle.key_step), or None when it takes `head`, or
    when git cannot say it now: a commit that the hub does not know, which can come later, so that is not kept."""
    mine, tip = release_blob(rev), release_blob(head)
    if not tip or mine in (None, tip):      # the release that the hub runs, whatever data came after it: no key to know
        return None
    key = (kit_dir(), rev, tip)
    with NAMED_LOCK:
        if key in KEY_STEPS:
            return KEY_STEPS[key]
    step, problem = lifecycle.key_step(kit_dir(), rev, head, git_plain_run)
    return None if problem else named_keep(KEY_STEPS, key, step)


def released_at(rev):
    """The revision of the release that commit `rev` runs, or None: no release.json that names one, or no answer."""
    text = kit_files(rev, (lifecycle.RELEASE_FILE,))[lifecycle.RELEASE_FILE] or b""
    return lifecycle.released(text.decode("utf-8", "replace"))[0]


def floor_commit(floor, head):
    """The newest commit of the hub's ref, up to `head`, that runs the release `floor` (lifecycle.read_floor names it),
    or None: no such commit, or no floor. What git answered is kept, and no answer is not: a status report asks under
    LOCK too (record_status), after the same question without it (helper_status)."""
    if not floor:
        return None
    key = (kit_dir(), floor, head)
    with NAMED_LOCK:
        if key in FLOOR_COMMITS:
            return FLOOR_COMMITS[key]
    code, out, _ = git_kit("log", "--first-parent", "--format=%H %P", head, "--", lifecycle.RELEASE_FILE)
    if code != 0:
        return None
    # `head`, and then the commit before each one that brought a release, the newest first
    for rev in [head, *(at for line in out.splitlines() for at in line.split()[1:2])]:
        code, _, said = git_kit("merge-base", "--is-ancestor", floor, rev)
        if code == 1 and not said:          # git's own no: this commit, and each one before it, is older than the floor
            break
        runs = released_at(rev) if code == 0 else None
        if not runs:
            return None
        if runs == floor:
            return named_keep(FLOOR_COMMITS, key, rev)
    return named_keep(FLOOR_COMMITS, key, None)


# In the lifecycle.py of a checkout that checks a release with the keys of its user's floor (floor_checks).
FLOOR_CHECK = b"check = lowest if lowest and "


def floor_checks(rev, floor):
    """True when a server's service, or a task's start, on a checkout at `rev` checks a release with the keys of the
    release `floor` that its user's floor names, as lifecycle._follow_hub_commit chooses them: its code has that check,
    and it runs a release that the floor's comes after. Each other one uses the keys of its own commit: a checkout that
    took no release yet does, whatever the floor names."""
    if not (floor and isinstance(rev, str) and COMMIT_ID.fullmatch(rev)):
        return False
    runs = released_at(rev)
    return bool(runs) and runs != floor and contains_revision(floor, runs) and \
        FLOOR_CHECK in (kit_files(rev, ("lifecycle.py",))["lifecycle.py"] or b"")


def floor_members(kind, name):
    """([(the revision that it reports, whether the others wait for it)], the release that their floor names or None)
    of each checkout under the release floor of this agent's helper (kind "agent") or of this server's service
    ("server"), itself first. The floor is the OS user's (lifecycle.floor_path): on a Linux server each agent has its
    own, on a Mac every agent, the server's service and a hub there are one user, and so are the service and the hub of
    a hub's own Linux server that takes agents (hub_shared). The others wait for a helper that answers and whose last
    update did not fail: not for one that is off or on which the release does not start, and never for the service,
    which takes the release after the one that the floor shuts it out of (release_machines).

    The floor is read, and only where it is the hub's own user's: what a checkout runs does not say that the floor rose
    with it, because a floor that could not be written stops no move (lifecycle.keep_floor)."""
    team = team_read()
    servers, agents_ = team.get("servers") or {}, team.get("agents") or {}
    user = lambda machine: (servers.get(machine) or {}).get("user")
    place = agent_os_user(team, name) if kind == "agent" else (name, user(name))
    who = [(kind, name)]
    if place and place[1] != OS_USER_UNKNOWN:
        who += [("agent", n) for n in agents_ if agent_os_user(team, n) == place and ("agent", n) != who[0]]
        if place[0] in servers and user(place[0]) == place[1] and kind != "server":
            who.append(("server", place[0]))
    found = []
    for its, n in who:
        row = q1("SELECT data, reported FROM machine_status WHERE agent=?" if its == "agent" else
                 "SELECT data, reported FROM server_status WHERE server=?", (n,))
        data = json.loads(row["data"]) if row else {}
        waited = its == "agent" and bool(row) and now() - row["reported"] <= MACHINE_STALE and \
            (data.get("start_check") or {}).get("result") != "refused" and \
            not q1("SELECT 1 FROM machine_updates WHERE agent=? AND state='failed'", (n,))
        found.append((data.get("revision"), waited))
    ours = place and (team.get("hub") or {}).get("machine") == place[0] and (
        (servers.get(place[0]) or {}).get("kind") == "mac" or hub_shared(team) and user(place[0]) == place[1])
    try:
        return found, lifecycle.read_floor(kit_floor())[0] if ours else None
    except ValueError:          # a file that is no text: read_floor names only the disk's errors
        return found, None


def machine_commit(head, kind, name, rev=None, cached=False, takes=False):
    """The commit that the hub names to this agent's helper (kind "agent") or to this server's service ("server"),
    whose tip is `head`: `head`, or the commit that it takes first because its keys are of before a change
    (machine_step). `rev`: the revision that it reports now, else the one of its last report. cached: no git (under
    LOCK): what the last call without it named, or None when something that it read has changed since.

    takes: for a helper's own update, which checks a move with the keys of its checkout (lifecycle.take). A task's start
    and the server's service, which this is without it, check it with the keys of the release floor when their
    checkout is behind it (floor_checks), where the hub can read that floor.

    **Checkouts under one release floor go together** (floor_members). The floor only rises, so the first of a Mac's
    checkouts on the newest release would refuse to the others' own updates the release that brings them its key: until
    each helper that answers runs that one, a checkout that has it already, or whose floor has, is named the commit
    that it runs, and stays there. A helper that a floor has passed comes back at its next task's start."""
    if not head:
        return None
    seen, lowest = floor_members(kind, name)
    if rev:
        seen[0] = (rev, True)
    key, made = (kit_dir(), kind, name, takes), (head, tuple(seen), lowest)
    if cached:
        with NAMED_LOCK:
            kept = NAMED_COMMITS.get(key)
        return kept[1] if kept and kept[0] == made else None

    def name_it():
        known = [(r, waited) for r, waited in seen if isinstance(r, str) and REVISION.match(r)]
        steps = {r: machine_step(r, head) for r, _ in known}
        own = seen[0][0]
        if own not in steps or not any(steps.values()):
            return head
        passed = floor_commit(lowest, head)
        if passed:
            steps[passed] = machine_step(passed, head)
        floor = own                     # the newest release that a checkout of this floor runs, or that the floor names
        for r in steps:
            if r != floor and contains_revision(r, floor):
                floor = r

        def ahead(step):                # still open to an own update: the floor is not of a release after it
            return step if step and (step.startswith(floor) or not contains_revision(floor, step)) else None
        by_own_keys = takes or lowest and not floor_checks(own, lowest)
        mine = by_own_keys and ahead(steps[own]) or steps[floor] or head
        others = {ahead(steps[r]) for r, waited in known[1:] if waited} - {None}
        first = next((s for s in others if all(contains_revision(o, s) for o in others)), None)
        if not first or contains_revision(first, mine):
            return mine
        code, out, _ = git_kit("rev-parse", "--verify", "-q", own + "^{commit}")
        return out.strip() if code == 0 else mine
    return named_keep(NAMED_COMMITS, key, (made, name_it()))[1]


# **Root's own programs that lack the release keys of the hub's release** (29 December 2026): the door, a host of the
# door's and a server's vault program check a release with key lists on their own disk. One that was off while the
# release went by that brought the hub's keys refuses every release after it, for good. That one release carries a
# signature that it knows, so the hub hands it that one first, however long ago it was, and its own once it has the keys
# or the program that it brought. Which one it gets comes from what that program says of itself (the keys that it
# names, its refusal, its program's checksum), never from the time. The hub lets nothing through with it: each of
# them checks the signature, and that it never goes back, itself.
KEY_RELEASES = collections.OrderedDict()    # {(checkout, the hub's release, the keys): the release key_release found}
KEY_RELEASE_SAID = {}                       # {who: (what key_release_said wrote last, when)}, in this process only
KEY_RELEASE_EVERY = 86400                   # seconds between two lines about one that stays where it is
KEY_RELEASE_LOCK = threading.Lock()         # the two above, and one write of KEY_STEP_REF at a time


def hub_release():
    """The signed manifest of the release that this hub's checkout runs, or None."""
    try:
        with open(os.path.join(kit_dir(), lifecycle.RELEASE_FILE), encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError):
        return None
    return manifest if isinstance(manifest, dict) else None


def keys_at(rev):
    """The release keys of both key files at this commit of the hub's checkout, as a set."""
    files = kit_files(rev, (releases.KEY_FILE, releases.EARLY_KEY_FILE))
    return {key for data in files.values() for key in releases.parse_keys((data or b"").decode("utf-8", "replace"))}


def keys_came():
    """(the commit that brought the hub's release keys, the commit before it), or None: the newest commit of its history
    that changed a key file and whose parent has some keys and lacks one of the hub's."""
    need = set(releases.every_key(kit_dir()))
    code, out, _ = git_kit("log", "--format=%H %P", "HEAD", "--", releases.KEY_FILE, releases.EARLY_KEY_FILE)
    for commit, *parents in (line.split() for line in (out if code == 0 else "").splitlines()):
        old = keys_at(parents[0]) if parents else set()
        if old and not need <= old:
            return commit, parents[0]
    return None


def key_release(manifest, keys=None):
    """The signed release that a program with these keys takes before `manifest`, the hub's own, or None when it takes
    that one. keys None: one that names no key it holds, as each from before this: the hub then goes by the lists of
    the commit before the one that brought its own.

    The hub has that release in its history of release.json. A hub that was made or put back at a later release has not,
    and asks the first release address, which keeps it for good. In both cases the hub checks the signature with the
    keys of the program that lacks the new ones, not with its own, which can have left the old ones, and gives it only
    when it is no stop and a commit of the hub's own history that brings a key which that program lacks. Where it finds
    none, the program gets the hub's release, and refuses it as before. Never called under LOCK: it starts git, and it
    can ask the channel."""
    need = set(releases.every_key(kit_dir()))
    if keys is None:
        came = keys_came()
        keys = tuple(sorted(keys_at(came[1]))) if came else ()

    def known(release):
        try:
            return not releases.check(release, keys)["hold"]
        except releases.Untrusted:
            return False
    if not keys or need <= set(keys) or known(manifest):
        return None
    place = (kit_dir(), manifest.get("revision"), keys)
    with NAMED_LOCK:
        if place in KEY_RELEASES:
            return KEY_RELEASES[place]
    code, out, _ = git_kit("log", "--first-parent", "--format=%H", "HEAD", "--", lifecycle.RELEASE_FILE)
    taken = out.split() if code == 0 else []        # the commits that brought a release, the newest first
    low, high = 0, len(taken)                       # those with the hub's keys stand before the ones without them
    while low < high:
        middle = (low + high) // 2
        low, high = (middle + 1, high) if need <= keys_at(taken[middle]) else (low, middle)
    found = None
    for commit in taken[max(low - 1, 0):]:          # the first one with them; after a second change, the one before it
        with contextlib.suppress(ValueError):
            one = json.loads(kit_files(commit, (lifecycle.RELEASE_FILE,))[lifecycle.RELEASE_FILE] or b"")
            if known(one):
                found = one
                break
    if not found or keys_at(found["revision"]) <= set(keys):
        found = releases.latest(release_channel(), keys, entitlement_token(),
                                early=setting("releases.early"))["manifest"]
    if not found or found["hold"] or git_kit("merge-base", "--is-ancestor", found["revision"], "HEAD")[0] != 0 or \
            keys_at(found["revision"]) <= set(keys):
        return None
    return named_keep(KEY_RELEASES, place, found)


def key_release_said(who, first, manifest, said):
    """The hub's log says when a program of root's gets another release than the hub's own (key_release), and again each
    day while that stays so: one that comes no further is seen there, with what it said of itself."""
    what, t0 = first and (said, first["revision"], manifest.get("revision")), now()
    with KEY_RELEASE_LOCK:
        kept = KEY_RELEASE_SAID.get(who)
        if not first:
            KEY_RELEASE_SAID.pop(who, None)
        if not first or kept and kept[0] == what and t0 - kept[1] < KEY_RELEASE_EVERY:
            return
        KEY_RELEASE_SAID[who] = (what, t0)
    log("hub", f"{said}: the hub gives it release {first['version']} ({first['revision'][:12]}) first, which brings "
               f"the keys of release {manifest.get('version')}")


KEY_STEP_SPACE = "founderizer-keys"         # git's namespace in which a vault program finds the first release
KEY_STEP_REF = f"refs/namespaces/{KEY_STEP_SPACE}/refs/heads/{lifecycle.CONFIG_BRANCH}"
BROKERS_OLD = collections.OrderedDict()     # {(the commit that brought the keys, a program's SHA-256): broker_old}


def broker_old(source):
    """Whether the vault program with this SHA-256 (broker_programs) is of a release before the one that brought the
    hub's release keys. False for a checksum that the hub's history does not hold: nothing says that it is old."""
    came = keys_came()
    if not came or not source:
        return False
    with NAMED_LOCK:
        if (came[0], source) in BROKERS_OLD:
            return BROKERS_OLD[came[0], source]

    def sums(*revisions):
        code, out, _ = git_kit("log", "--format=%H", *revisions, "--", VAULT_PROGRAM)
        return [vault_source(rev) for rev in out.split()] if code == 0 else [None]
    since = [vault_source(came[0]), *sums(f"{came[0]}..HEAD")]
    before = [] if source in since else sums(came[1])
    old = source in before
    return old if None in since + before else named_keep(BROKERS_OLD, (came[0], source), old)


def key_step_served(first):
    """Whether KEY_STEP_REF of the served repository names a commit that carries `first` (key_release): a tree with its
    signed release.json alone, on the release's own commit, so that a fetch brings both. The same release gives the
    same commit each time."""
    code, url, _ = git_kit("remote", "get-url", "origin")
    bare = kit_origin_path(url) if code == 0 else None
    if not kit_is_bare(bare):
        return False
    program, env = kit_git()
    env = dict(env, **{f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER") for what, value in
                       (("NAME", "Fleet hub"), ("EMAIL", "hub@fleet.invalid"), ("DATE", "1700000000 +0000"))})

    def git(*args, given=b""):
        r = subprocess.run([program, *GIT_OWN_SETTINGS, "--no-replace-objects", "--git-dir", bare, *args], input=given,
                           capture_output=True, timeout=CODE_GIT_LIMIT, env=env)
        return r.stdout.decode().strip() if r.returncode == 0 else ""
    with KEY_RELEASE_LOCK:
        try:
            blob = git("hash-object", "-w", "--stdin", given=json.dumps(first, sort_keys=True).encode())
            tree = blob and git("mktree", given=f"100644 blob {blob}\t{lifecycle.RELEASE_FILE}\n".encode())
            commit = tree and git("commit-tree", "-p", first["revision"], "-m", "The release with the keys", tree)
            if commit and git("rev-parse", "--verify", "-q", KEY_STEP_REF) != commit:
                git("update-ref", "--no-deref", KEY_STEP_REF, commit)
            return bool(commit) and git("rev-parse", "--verify", "-q", KEY_STEP_REF) == commit
        except (OSError, subprocess.SubprocessError):
            return False


def vault_step(server):
    """The git namespace in which this server's vault program, which fetches now, finds the configuration ref with the
    release that brings the hub's release keys, or None when it gets the hub's own: where its lists are the new ones
    (root's upkeep says so), or where the hub does not know its program as one from before them (broker_old)."""
    broker, manifest = broker_programs().get(server), hub_release()
    first = None
    if broker and manifest and (upkeep_whole(server) or {}).get("lists") != "new" and broker_old(broker["source"]):
        first = key_release(manifest)
    key_release_said("vault " + server, first, manifest or {}, f"the vault program on server {server} "
                     f"({broker['source'][:12] if broker else ''}) is of before the change of the release keys. If "
                     f"this line comes again tomorrow, repair that server from the app")
    return KEY_STEP_SPACE if first and key_step_served(first) else None


# **The hub's own commit for root's vault program** (Vault's release read; the ref agreed with Vault and Setup on 3
# December 2026): root takes a release of vault.py only from the commit of the configuration ref that the hub itself
# runs (config_head), never from the ref's tip, which any writer of the bare repository moves, and it takes no word from
# its caller. So the hub serves that commit beside the ref, in the repository that it serves, as KIT_HEAD_REF, and
# root's keyed fetch takes both in one fetch (vault.PROGRAM_HEAD_REF; on the hub's own machine root reads the hub
# checkout's HEAD itself).
KIT_HEAD_REF = "refs/fleet/config-head"
KIT_HEAD_TURN = threading.Lock()    # one write of it at a time, so each move's write comes after the one before it;
#                                     move_kit, under LOCK, can wait here for the git calls of the tick's look (at most
#                                     their limits, on a disk that hangs: reader A's NIT 2 of 0ad26cf1d)
KIT_HEAD_LOCK_AGE = 60              # seconds from which git's lock of the ref is one that a kill left: update-ref holds
#                                     it for milliseconds, and only the hub writes the ref, one write at a time
KIT_HEAD_TOLD = {"said": None,      # the last cause that the log said of a ref that does not name the hub's commit,
                 "shadows": []}     # and the last names of KIT_HEAD_SHADOWS that it said
KIT_HEAD_SHADOWS = (f"refs/{KIT_HEAD_REF}", f"refs/tags/{KIT_HEAD_REF}", f"refs/heads/{KIT_HEAD_REF}",
                    f"refs/remotes/{KIT_HEAD_REF}", f"refs/remotes/{KIT_HEAD_REF}/HEAD")
#                     what git's short rules (refs.c) try after KIT_HEAD_REF itself: a ref of one of them answers a read
#                     that names KIT_HEAD_REF while it is missing (reader B's N2 of 696647e44)


def kit_head_git(git, env, *args):
    """One git call of kit_head_served on the served repository (`git`: its git command, with `env`), within
    CODE_GIT_LIMIT. Its output is text, and a byte that is no UTF-8 (a symbolic ref's target, a path) comes as an escape
    (backslashreplace), so that no decode raises out of move_kit after its merge (reader B's N4 of a0abf03bf)."""
    return subprocess.run([*git, *args], capture_output=True, text=True, errors="backslashreplace",
                          timeout=CODE_GIT_LIMIT, stdin=subprocess.DEVNULL, env=env)


def kit_head_read(git, env):
    """(the commit that KIT_HEAD_REF of the served repository names, or None; the names of KIT_HEAD_SHADOWS that are
    refs there). The ref is read by its full name alone (for-each-ref, and its line by the exact name): `rev-parse`
    took a ref of KIT_HEAD_SHADOWS while KIT_HEAD_REF was missing or dangling, and the hub's write from that value
    then failed for good (reader B's N2 of 696647e44); a ref under it (refs/fleet/config-head/<x>) is no answer
    either. A symbolic ref answers with the commit that it resolves to, a dangling one with nothing, and a ref to an
    object that the repository lacks with that object's id."""
    r = kit_head_git(git, env, "for-each-ref", "--format=%(objectname) %(refname)", KIT_HEAD_REF, *KIT_HEAD_SHADOWS)
    named = {}
    for line in r.stdout.splitlines() if r.returncode == 0 else ():
        value, _, name = line.partition(" ")
        named[name] = value
    return named.get(KIT_HEAD_REF), [name for name in KIT_HEAD_SHADOWS if name in named]


def kit_head_served():
    """KIT_HEAD_REF of the bare repository that the hub checkout's origin is (the one that the hub serves, and writes
    with git's plumbing): a direct ref, never a symbolic one, in a folder refs/fleet of the hub's own, to config_head;
    what stands in place of it goes first (kit_head_cleared). Written after each move of the checkout
    (move_kit), once at the hub's start (kit_leftovers_ended), and at the tick's look at the ref (kit_outside_sweep),
    which finds a move of the checkout outside the hub (hub.sh, a person's fast-forward) and a ref that another writer
    moved. Only by update-ref from the value that it read just before (none: the ref must not be there), so that no
    write moves the ref from a value that the hub did not read, with GIT_OWN_SETTINGS and kit_git's environment (no hook
    of the origin's runs). It is served to each reader of refs/heads/config, by the same route and the same check (a
    reader with a key over /code/; before step (c) also one with no key there and over git://), and tells such a reader
    no more than the id of a commit of config's history. It names a commit that the hub runs or ran, not always the
    newest (reader B's N2 of 0ad26cf1d): after a write that git refused, after a move of the checkout while no hub ran
    (until the start), in the milliseconds between move_kit's merge and its write, and after a restore (which can name
    an older commit than the one before). The value is read by the ref's full name (kit_head_read: reader B's N2 of
    696647e44). A ref of KIT_HEAD_SHADOWS, which a reader that names the ref by git's short rules gets while the ref is
    missing, is said once in the log and left: it is outside refs/fleet, maybe a branch of another writer's, and the
    hub's write puts the ref back, which those rules take first.

    A known limit (Vault's condition of 3 December 2026): the ref is only as safe as the hub's own user. A process that
    runs as that user can point it, and config_head (the hub checkout's HEAD), at a commit of its own, as it can move
    refs/heads/config: it can write the hub's checkout, its bare repository and its records, so no form of the ref keeps
    it out (SECURITY.md). The defence is that nothing else runs as the hub's user: os_user_sweep holds an agent that
    does and tells the manager again while nobody acts, and the hub's health warns with manager_hub_user. Nothing is
    written where the origin is no bare repository of this machine, or where the hub reads no commit at its HEAD (the
    ref then stays as it was); and a write that git refuses (an origin that lacks the commit, a lock, a ref that moved
    after the read) leaves it as it was until the next one. A lock that a kill left goes once it is older than
    KIT_HEAD_LOCK_AGE. The age is the guard: the look in KIT_PROC (kit_files_held) finds only a process that keeps the
    file open, and git closes the lock's descriptor once it has written it (reader B's N3 and reader A's NIT 3 of
    a0abf03bf), so a live write is told by its age alone, which holds because only the hub writes the ref, one write at
    a time, each within CODE_GIT_LIMIT. Where the system has no KIT_PROC (macOS), an old lock stays, and each write
    fails until a person removes it, with one line in the log for it (KIT_HEAD_TOLD).

    None, or why the ref does not name the hub's commit now, which the log says once for each cause in a row."""
    problem = None
    with KIT_HEAD_TURN:
        head = config_head()
        code, url, _ = git_kit("remote", "get-url", "origin")
        bare = kit_origin_path(url) if code == 0 else None
        if head is None:
            return None
        program, env = kit_git()
        git = [program, *GIT_OWN_SETTINGS, "--no-replace-objects", "--git-dir", bare]
        try:
            if not kit_is_bare(bare):
                return None
            problem = kit_head_cleared(bare, git, env, head)
            if problem:
                raise KitHeadUnclear(problem)
            served, shadows = kit_head_read(git, env)
            told, KIT_HEAD_TOLD["shadows"] = KIT_HEAD_TOLD["shadows"], shadows
            if shadows and shadows != told:     # left: outside refs/fleet, another writer's, and no read of the hub's
                print(f"{bare} holds {', '.join(shadows)}, which a reader that names {KIT_HEAD_REF} by git's short "
                      f"rules gets while {KIT_HEAD_REF} is missing; the hub leaves it, and reads and writes "
                      f"{KIT_HEAD_REF} by its full name.", flush=True)
            if served != head:
                w = kit_head_git(git, env, "update-ref", "--no-deref", "-m", "Fleet hub head", KIT_HEAD_REF, head,
                                 served or "0" * len(head))
                if w.returncode != 0:
                    said = next((line.strip() for line in (w.stderr or w.stdout).splitlines() if line.strip()), "")
                    problem = (f"the hub could not point {KIT_HEAD_REF} of {bare} at its own commit {head[:12]}: "
                               f"{said[:300]}")    # git's first line names what stopped it (a lock: its path)
        except (OSError, subprocess.SubprocessError, KitHeadUnclear, KitFault) as e:
            problem = f"the hub could not point {KIT_HEAD_REF} of {bare} at its own commit {head[:12]}: {e}"
        said, KIT_HEAD_TOLD["said"] = KIT_HEAD_TOLD["said"], problem
    if problem and problem != said:
        print(problem, flush=True)
    return problem


class KitHeadUnclear(Exception):
    """kit_head_cleared could not clear the ref's place: nothing is written."""


def kit_head_cleared(bare, git, env, head):
    """Before kit_head_served reads KIT_HEAD_REF of `bare` (`git`: its git command, with `env`; `head`: the hub's
    commit): what stands in place of a direct ref in a folder of the hub's own goes, each with one line in the log
    (reader B's MUST 1 and reader A's SHOULD 1 of 0ad26cf1d). The read resolves the ref, and the hub writes only a value
    that differs, so each of these stayed for good while the tip was the hub's commit, and from then on the ref followed
    the tip (another writer's push, the hub's own push before its take-in, a release commit that waits), so that root's
    vault program could take vault.py from a commit that the hub never runs:
      - refs/fleet that is no folder of the hub's user: a link (git wrote the ref, and its lock, in the link's target,
        maybe a folder of another user, which could then set the ref and block each write with a lock) goes as a
        link, never followed; another kind of file, or another user's folder, goes too;
      - the ref's own file that is no regular file of the hub's user: a link (one with a target that does not start
        with refs/ git reads as a plain ref, and `symbolic-ref` does not see it), a FIFO (which held each read until
        its time limit, under LOCK in move_kit: reader B's N3), a folder;
      - git's lock of the ref that a kill left (KIT_HEAD_LOCK_AGE, which is the guard: kit_files_held sees only a
        process that keeps the file open, and git does not once it has written the lock: reader A's NIT 1, reader
        B's N3 of a0abf03bf), before the next step, which needs that lock (reader A's NIT 1 of 9f83c6263);
      - a symbolic ref (`git symbolic-ref`). One that resolves becomes a direct ref to `head`, from the value that it
        resolves to (`update-ref --no-deref`, which takes the ref's own lock alone; a delete also takes
        packed-refs.lock, which a kill of a delete leaves and nothing of the hub's removes: reader B's N1 of a0abf03bf).
        A dangling one, which no write from a value can replace, goes (`update-ref --no-deref -d`), and so does one
        whose replace git refuses (an origin that lacks `head`), so that readers get no ref and not one that follows
        config's tip (reader A's SHOULD 1 and reader B's N1 of 696647e44). Beside such a packed-refs.lock that delete
        fails too, and the symbolic ref stays: a dangling one gives no reader a ref, and one that resolves (with an
        origin that lacks `head` as well) follows config's tip. Its target never changes.
    None, or why the place cannot be cleared: nothing is written then. Two things stay, on the safe side (the ref lags,
    or no reader gets one, so root takes no release: reader B's N2 of 9f83c6263): a lock that is no regular file of the
    hub's user, and a ref file of the hub's user that git cannot read. Each write fails while one stays, with one line
    in the log for each cause in a row (KIT_HEAD_TOLD: reader B's N2 and reader A's NIT 1 of a0abf03bf). Beside a
    symbolic ref that resolves, a lock of the ref that stays (one of those, or an old one where there is no KIT_PROC)
    keeps the symbolic ref too, and the ref then follows config's tip until a person removes the lock, with one line in
    the log: a symbolic ref there needs the hub's own user, which is the limit of kit_head_served (reader B's N1 of
    a0abf03bf). The folders above refs/fleet (refs/, the repository's own path) are not looked at: a link there moves
    refs/heads/config too, which is the configuration ref's own limit (reader B's N1 of 9f83c6263). A repository with
    reftable has none of these files, and git's own check of a symbolic ref still runs there."""
    fleet = os.path.join(bare, *KIT_HEAD_REF.split("/")[:-1])
    loose = os.path.join(bare, *KIT_HEAD_REF.split("/"))
    mine = os.getuid()
    for path, kind, right in ((fleet, "folder", stat.S_ISDIR), (loose, "ref file", stat.S_ISREG)):
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as e:
            return f"the hub cannot read {path}: {e}"
        if right(st.st_mode) and st.st_uid == mine:
            continue
        if not kit_pack_gone(path):
            return f"{path} is no {kind} of the hub's own, and the hub cannot remove it"
        print(f"The hub removed {path}, which was no {kind} of its own (a link, another kind of file or another "
              f"user's): {KIT_HEAD_REF} is a direct ref in a folder of the hub's.", flush=True)
    lock = loose + ".lock"
    try:
        st = os.lstat(lock)
    except OSError:
        st = None                       # no lock, or one that the write's own words then name
    if st and stat.S_ISREG(st.st_mode) and st.st_uid == mine and time.time() - st.st_mtime > KIT_HEAD_LOCK_AGE:
        held = kit_files_held([lock])
        if held is not None and lock not in held and kit_pack_gone(lock):
            print(f"The hub removed {lock}, which a write of its own that a kill cut left.", flush=True)
    r = kit_head_git(git, env, "symbolic-ref", "-q", KIT_HEAD_REF)
    if r.returncode == 0:
        value, d = kit_head_read(git, env)[0], None
        if value:
            d = kit_head_git(git, env, "update-ref", "--no-deref", "-m", "Fleet hub head", KIT_HEAD_REF, head, value)
        if d is None or d.returncode != 0:      # a dangling one, or a replace that git refused: no ref, the safe side
            d = kit_head_git(git, env, "update-ref", "--no-deref", "-d", KIT_HEAD_REF)
        if d.returncode != 0:
            return (f"the symbolic ref {KIT_HEAD_REF} -> {r.stdout.strip()} stays: "
                    f"{(d.stderr or d.stdout).strip()[-200:]}")
        print(f"The hub removed the symbolic ref {KIT_HEAD_REF} -> {r.stdout.strip()} of {bare}, as it read it, for a "
              f"direct ref.", flush=True)
    return None


# One line of a profile's "Knowledge files" by the helper's own rule (fleet.KNOWLEDGE_LINE): the map names exactly the
# files that the helper puts into a start (fleet.knowledge_texts), also when the section does not parse for the hub's
# stricter knowledge_list.
STEERING_KNOWLEDGE = re.compile(r"[-*] (knowledge/[A-Za-z0-9._/-]+\.md)")
STEERING_READ = collections.OrderedDict()   # {(checkout, commit, agent): the map}: a commit names its files for ever
STEERING_KEPT = 64
STEERING_HELD = {}                          # {agent: since}: its task starts wait for a map that the hub can read
# A read that failed, kept for HEADS_RETRY seconds: {(checkout, its tip or "", agent or ""): when}. While git fails, the
# long poll of each helper with a waiting start asks again every half second, and many helpers ask in the same second:
# each of them runs no git again before then (start_heads).
HEADS_FAILED = {}
HEADS_RETRY = 5.0
HEADS_LOCK = threading.Lock()       # HEADS_FAILED, STEERING_HELD, STEERING_HOLDS and STEERING_TOLD: many poll threads


def steering_knowledge(text):
    """The knowledge files that a profile's text lists, as fleet.knowledge_texts reads them: each line "- knowledge/
    <name>.md" or "* ..." of the section "Knowledge files" (its title line may hold the first), with no "..", each
    once, the first 32."""
    paths, inside = [], False
    for line in text.replace("\r\n", "\n").split("\n"):
        title = SECTION_LINE.match(line)
        if title:
            inside = title.group(1).strip().lower() == "knowledge files"
            line = title.group(2)
        found = STEERING_KNOWLEDGE.fullmatch(line.strip()) if inside else None
        if found and ".." not in found.group(1).split("/") and found.group(1) not in paths:
            paths.append(found.group(1))
    return paths[:32]


def steering_hashes(agent, head):
    """{path: the SHA-256 of its bytes at commit `head`, or None where `head` holds no file at that path} of each file
    of the configuration ref that steers a session of this agent: team.json, RULES.md, every file of rules/, the agent's
    profile, each knowledge file that the profile's "Knowledge files" lists (by the helper's rule, steering_knowledge),
    and every file of skills/<agent>/ (fleet.skills_text reads them into each start). Read from git at `head`, never
    from a working tree. None when git does not give each of them whole now (KitUnread, or a list of rules/ or of the
    skills that failed): a part of the map would pass a checkout that differs in a file it leaves out."""
    key = (kit_dir(), head, agent)
    with KIT_FILES_LOCK:
        if key in STEERING_READ:
            STEERING_READ.move_to_end(key)
            return dict(STEERING_READ[key])
    listed = {}
    for folder in ("rules/", f"{SKILLS}/{agent}/"):
        code, out, _ = git_kit("ls-tree", "-r", "-z", "--name-only", head, "--", folder)
        if code != 0:
            return None
        listed[folder] = sorted(p for p in out.split("\0") if p)
    try:
        profile = kit_file(head, f"profiles/{agent}.md")
        knowledge = steering_knowledge(profile.decode("utf-8", "replace")) if profile is not None else []
        paths = list(dict.fromkeys(["team.json", "RULES.md", *listed["rules/"], f"profiles/{agent}.md", *knowledge,
                                    *listed[f"{SKILLS}/{agent}/"]]))
        found = kit_files(head, paths)
        found = {path: data if data is not None else kit_file(head, path) for path, data in found.items()}
    except KitUnread:
        return None
    hashes = {path: hashlib.sha256(data).hexdigest() if data is not None else None for path, data in found.items()}
    with KIT_FILES_LOCK:
        STEERING_READ[key] = hashes
        while len(STEERING_READ) > STEERING_KEPT:
            STEERING_READ.popitem(last=False)
    return dict(hashes)


def start_heads(agent, cached=False):
    """What an answer that starts a session of this agent adds: {CONFIG_HEAD, STEERING} at the hub's tip of this moment,
    or at the commit that a machine that slept takes first (machine_commit: its session then starts on the rules of
    that commit, and not on the older ones that its checkout holds), both or neither: {} when the tip or any steering
    file cannot be read whole now. A task's start then waits in the hub (the events answer holds it, fail closed, for a
    helper that checks the map); the other starts say so (open_heads). A read that failed is not tried again for
    HEADS_RETRY seconds (HEADS_FAILED): no git runs for it meanwhile. cached: the map only from STEERING_READ, which a
    read before LOCK filled, so that no git runs under LOCK; a tip that moved since that read gives {}, and its start
    waits for the next poll."""
    t0, folder = time.monotonic(), kit_dir()
    if cached:
        # the checkout's files only, never git (config_head's fallback for a worktree or reftable): under LOCK no git
        # runs, and a tip that the files do not say holds the start to the next poll
        head = head_commit(folder)
        head = machine_commit(head, "agent", agent, cached=True) if head else None
        with KIT_FILES_LOCK:
            steering = STEERING_READ.get((folder, head, agent)) if head else None
        return {CONFIG_HEAD: head, STEERING: dict(steering)} if steering is not None else {}

    def failed(key):
        with HEADS_LOCK:
            at = HEADS_FAILED.get(key)
        return at is not None and t0 - at < HEADS_RETRY

    def fails(key):
        with HEADS_LOCK:
            HEADS_FAILED[key] = t0
            while len(HEADS_FAILED) > STEERING_KEPT:
                HEADS_FAILED.pop(next(iter(HEADS_FAILED)), None)

    if failed((folder, "", "")):
        return {}
    head = config_head()
    if not head:
        fails((folder, "", ""))
        return {}
    head = machine_commit(head, "agent", agent)
    if failed((folder, head, agent)):
        return {}
    steering = steering_hashes(agent, head)
    if steering is None:
        fails((folder, head, agent))
        return {}
    with HEADS_LOCK:
        HEADS_FAILED.pop((folder, head, agent), None)
        HEADS_FAILED.pop((folder, "", ""), None)
    return {CONFIG_HEAD: head, STEERING: steering}


def heads_retry_in(agent):
    """Seconds until start_heads reads again for `agent`: the soonest end of HEADS_RETRY of a failed read of its (the
    tip's, or its steering files at a tip) that still holds, else HEADS_RETRY. The events' long poll holds a start
    until then (R12 wakes it at no row of this)."""
    t0, folder = time.monotonic(), kit_dir()
    with HEADS_LOCK:
        left = [at + HEADS_RETRY - t0 for (place, _head, who), at in HEADS_FAILED.items()
                if place == folder and who in ("", agent) and at + HEADS_RETRY > t0]
    return min(left) if left else HEADS_RETRY


STEERING_UNREAD = "steering_unread"     # in an answer that starts a session and never waits: the map was not read
STEERING_HOLD_TELL = 75                 # held polls of one task (about 10 minutes of a helper's 8 s polls), then a line
STEERING_HOLDS = {}                     # {task id: the polls that held its start}
STEERING_TOLD = set()                   # the tasks whose requester was told that their start waits


def open_heads(agent):
    """What the answers that start a session and never wait add (the standing manager session and the owner chat, from
    GET /events/<agent>?after=-1; a conversation's start): start_heads, or STEERING_UNREAD with config_head when the
    hub knows it. A held manager session would stop the fleet's work, so the helper decides (Release's P4)."""
    heads = start_heads(agent)
    if heads:
        return heads
    head = config_head()
    return {STEERING_UNREAD: True, **({CONFIG_HEAD: machine_commit(head, "agent", agent)} if head else {})}


def steering_holds_told(agent, held, gone):
    """Inside LOCK: one more held poll for each task of `held`; at STEERING_HOLD_TELL of them its requester reads once
    that its start waits, with the existing words of a start that cannot come yet. `gone`: tasks whose start went out
    now, whose count ends."""
    with HEADS_LOCK:
        for tid in gone:
            STEERING_HOLDS.pop(tid, None)
        counted = list(STEERING_HOLDS)
    for tid in counted:             # a task that ended while its start waited is forgotten
        row = q1("SELECT state FROM tasks WHERE id=?", (tid,))
        if not row or row["state"] in TERMINAL:
            with HEADS_LOCK:
                STEERING_HOLDS.pop(tid, None)
                STEERING_TOLD.discard(tid)
    for tid in held:
        with HEADS_LOCK:
            STEERING_HOLDS[tid] = count = STEERING_HOLDS.get(tid, 0) + 1
            tell = count >= STEERING_HOLD_TELL and tid not in STEERING_TOLD
        t = q1("SELECT id, title, requester, state FROM tasks WHERE id=?", (tid,))
        if t and t["state"] not in TERMINAL and tell:
            with HEADS_LOCK:
                STEERING_TOLD.add(tid)
            # an answer task's requester is its own holder, and emit sends it no such line (B5's way up): no log then
            if emit(t["requester"], "say", f"[hub] The session of {tref(tid)} ({t['title']}) cannot start on {agent}: "
                    f"the hub cannot read the files that steer {agent} at its own commit. The hub gives the start as "
                    f"soon as it can read them.", task=tid) is not None:
                log("hub", f"told the requester of {tref(tid)} that its start waits for the files that steer {agent}")


def steering_held(agent, held):
    """One log line when the task starts of `agent` begin to wait for a map that the hub cannot read, and one when they
    go out again, with how long they waited: no line at each poll of a git fault that lasts. No card shows it."""
    with HEADS_LOCK:
        began = held and agent not in STEERING_HELD
        if began:
            STEERING_HELD[agent] = now()
        since = None if held else STEERING_HELD.pop(agent, None)
    if began:
        log("hub", f"holds the task starts of {agent}: it cannot read its own tip or each file that steers {agent} "
                   f"there; they go out at the first poll at which it can")
    elif since is not None:
        waited = now() - since
        log("hub", f"gives the task starts of {agent} again, after {int(waited)} seconds: it reads the files that steer "
                   f"{agent} at its tip")


SIGNIN_ENDS_RANGE = 400 * 86400        # a sign-in date that a reading may give, either side of now (signin_ends_kept)


def signin_ends_kept(value):
    """{"signin_ends": seconds} of a runtime in a machine's reading, or {} for none: the date of its Claude sign-in
    (lifecycle.signin_ends), a whole number within SIGNIN_ENDS_RANGE of now. Anything else is no date and refuses
    nothing of the report: text, a bool, a number of milliseconds, a date years away. The hub keeps a number here and
    nothing more: /ui/machines gives it, and the manager hears of it before it comes (signin_ends_sweep)."""
    if isinstance(value, float) and math.isfinite(value):
        value = int(value)
    # in whole numbers: a huge one less the float of now() is an OverflowError, which would lose the whole report
    if isinstance(value, bool) or not isinstance(value, int) or abs(value - int(now())) > SIGNIN_ENDS_RANGE:
        return {}
    return {"signin_ends": value}


def renewal_kept(entry):
    """What a runtime's entry `entry` in a machine's reading says of its Claude sign-in, for its renewal
    (start_renewal): signin_ends (signin_ends_kept); signin_ends_early, in seconds, the date that Claude Code itself
    names, never later than signin_ends; org, the account's organization, a UUID; and signin_held, true while the
    machine's helper holds the work of that sign-in (held_said). A value of another form is left out, and refuses
    nothing of the report."""
    kept = signin_ends_kept(entry.get("signin_ends"))
    early = signin_ends_kept(entry.get("signin_ends_early")).get("signin_ends")
    org = org_id(entry.get("org"))
    return {**kept, **({"signin_ends_early": early} if kept and early and early <= kept["signin_ends"] else {}),
            **({"org": org} if org else {}), **({"signin_held": True} if entry.get("signin_held") is True else {})}


def _optional(value, kind, limit=200):
    if value is None:
        return None
    if kind is bool:
        if not isinstance(value, bool):
            raise ValueError("expected true, false or null")
        return value
    if kind is int:
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1000000:
            raise ValueError("expected a whole number or null")
        return value
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError("expected short text or null")
    return value.strip()


def runtime_update(value):
    """The last update of one runtime by its helper (lifecycle.Lifecycle.update_runtime): {result, at, detail}, or None.
    It is an optional field of a newer helper, so a value of another shape is dropped and never refuses the status."""
    if not isinstance(value, dict) or value.get("result") not in RUNTIME_RESULTS:
        return None
    at, detail = value.get("at"), value.get("detail")
    if isinstance(at, bool) or not isinstance(at, (int, float)) or not math.isfinite(at) or not isinstance(detail, str):
        return None
    return {"result": value["result"], "at": at, "detail": detail.strip()[:300]}


def figure(value, whole=True):
    """One figure of a machine's load or an agent's use: a number from 0 to 2⁵³, which every app reads, else None. Like
    runtime_update, an optional field of a newer reading: a value of another shape is dropped and never refuses the
    status."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 2 ** 53:
        return None
    return int(value) if whole else round(float(value), 1)


def load_reading(value):
    """A server's load as its service measured it (lifecycle.machine_load), or None."""
    if not isinstance(value, dict):
        return None
    return {k: figure(value.get(k), k != "cpu_percent") for k in lifecycle.LOAD_KEYS}


BROWSER_STATES = ("ready", "missing", "table_missing", "unsupported")
BROWSER_PROOFS = ("holds", "open", "unread")


def browser_status(value):
    """A Linux server's browser parts as its service read them (lifecycle.browser_reading, with its live proof in
    server.Service.browser_proof: how many agents got each verdict, and whether the service could keep the verdicts
    for their helpers), or None. Like
    load_reading, an optional field of a newer reading: a value of another shape is dropped whole and never refuses
    the status. Its step ports (`step_ports`, lifecycle.browser_step_rows) are {} where a service sent none or sent
    another shape: they drop nothing else."""
    if not isinstance(value, dict) or value.get("state") not in BROWSER_STATES:
        return None
    if value["state"] == "unsupported":
        return {"state": "unsupported"}
    files, ports, missing = value.get("files"), lifecycle.browser_port_rows(value.get("ports")), value.get("missing")
    uid = lambda v: v is None or type(v) is int and 0 <= v < 2 ** 32
    chrome, unit, proof, kept = value.get("chrome"), value.get("unit"), value.get("proof"), value.get("proof_kept")
    if not isinstance(files, dict) or set(files) != set(lifecycle.BROWSER_PARTS) or not all(
            v is None or isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for v in files.values()) \
            or ports is None or not isinstance(missing, list) or len(missing) > len(lifecycle.BROWSER_PACKAGES) \
            or not all(isinstance(p, str) and p in lifecycle.BROWSER_PACKAGES for p in missing) \
            or not (chrome is None or isinstance(chrome, str) and re.fullmatch(r"[0-9A-Za-z.+:~-]{1,60}", chrome)) \
            or not (unit is None or isinstance(unit, str) and re.fullmatch(r"[a-z-]{1,20}", unit)) \
            or not (proof is None or isinstance(proof, dict) and set(proof) == set(BROWSER_PROOFS) and all(
                type(n) is int and 0 <= n <= 99 for n in proof.values())) or kept not in (None, True, False) \
            or not isinstance(value.get("added"), bool) or not uid(value.get("broker")) or not uid(value.get("worker")):
        return None
    verified = value.get("verified_screens")
    screens = {row["user"]: row["screen"] for row in ports if isinstance(verified, dict) and
               type(verified.get(row["user"])) is int and verified[row["user"]] == row["screen"]}
    steps = lifecycle.browser_step_rows(value.get("step_ports")) or {}
    held = value.get("verified_steps")      # each step port whose own verdict holds: only one of `steps`, as it is
    steps_held = {user: port for user, port in steps.items() if isinstance(held, dict) and held.get(user) == port and
                  type(held.get(user)) is int}
    return {"state": value["state"], "chrome": chrome, "missing": sorted(set(missing)), "files": dict(files),
            "unit": unit, "ports": ports, "added": value["added"], "broker": value.get("broker"),
            "worker": value.get("worker"), "proof": proof, "proof_kept": kept,
            **({"verified_screens": screens} if verified is not None else {}),
            # B5 piece 4: the agents' step ports beside the rows, never in them, for the Mac's writer of the ports file;
            # {} from an older service or for a value of another shape, which never drops the rest
            "step_ports": steps,
            # and those whose live proof holds (step_port_not_ready); absent from a service from before it
            **({"verified_steps": steps_held} if held is not None else {})}


def room_status(value):
    """The room for a Linux server's browsers as its service measured it (lifecycle.room_reading), or None: each figure
    a number, or None."""
    if not isinstance(value, dict):
        return None
    return {k: figure(value.get(k)) for k in lifecycle.ROOM_KEYS}


def use_reading(value):
    """What an agent's own processes use, as its helper measured it (lifecycle.agent_use), or None."""
    if not isinstance(value, dict):
        return None
    return {"cpu_percent": figure(value.get("cpu_percent"), False), "memory": figure(value.get("memory"))}


def upkeep_status(value):
    """What a Linux server says of root's upkeep of it (lifecycle.upkeep), or None. An older helper sends none, and a
    value of another shape is dropped whole and never refuses the report: both read as "not known" (upkeep_state). It is
    kept beside `security` and not in it, because the owner API hands that object on whole. An agent's word is a key of
    lifecycle.UPKEEP_STATES or a newer release's, never a text of the server's. `lists` stays only as "new" or "old"."""
    if not isinstance(value, dict) or not all(isinstance(value.get(k), bool) for k in ("timer", "off", "lock")):
        return None
    ran, users = value.get("ran_at"), value.get("agents")
    if not (ran is None or type(ran) is int and 0 <= ran < 2 ** 40) or not isinstance(users, dict) \
            or len(users) > 64 or not all(SSH_USER.match(name) and isinstance(word, str)
                                          and re.fullmatch(r"[a-z_]{1,24}", word) for name, word in users.items()):
        return None
    return {"timer": value["timer"], "ran_at": ran, "off": value["off"], "lock": value["lock"], "agents": dict(users),
            **({"lists": value["lists"]} if value.get("lists") in ("new", "old") else {})}


def start_check_status(value):
    """The result of a machine's last start check of a release (lifecycle.keep_start_check), as a helper's report and a
    server service's reading carry it, or None. Like load_reading, an optional field of a newer machine: a value of
    another shape is dropped whole and never refuses the report. `release` and `keeps` are a release's version
    (releases.VERSION, which also takes the 12 to 40 characters of a commit) and nothing else. The machine's `at` is
    kept as `checked_at`, so that a refusal served again with a new time changes nothing that the apps read at once
    (untimed). Nothing of it reaches the owner's words: the hub names the releases from its own records
    (refused_starts)."""
    if not isinstance(value, dict) or value.get("result") not in lifecycle.START_RESULTS:
        return None
    release, revision, keeps, reason, at = (value.get(k) for k in ("release", "revision", "keeps", "reason", "at"))
    named = lambda v: isinstance(v, str) and bool(releases.VERSION.fullmatch(v))
    if not named(release) or not (keeps is None or named(keeps)) or \
            not (revision is None or isinstance(revision, str) and lifecycle.COMMIT.fullmatch(revision)) or \
            not (reason is None or isinstance(reason, str) and len(reason) <= 300) or \
            isinstance(at, bool) or not isinstance(at, (int, float)) or not math.isfinite(at):
        return None
    return {"result": value["result"], "release": release, "revision": revision, "keeps": keeps, "reason": reason,
            "checked_at": at}


READING_AGE_MAX = 120          # seconds a reading may be older than its report; a larger age is no reading's own


def reading_age_of(value):
    """The seconds between reading the runtimes and posting the report, as the helper measured them on its monotonic
    clock. A missing or bad value is 0, so a reading of an older helper is dated at its arrival, as before."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return 0.0
    return float(min(max(value, 0.0), READING_AGE_MAX))


def desktop_status(value):
    """A Mac's own reading of what only hands there can put right (lifecycle.Lifecycle.desktop), or None.
    `chatgpt_app` is None from a server service older than 19 November 2026, which does not say, and `vault_chrome`
    (one word of lifecycle.VAULT_CHROME) from one older than 20 November 2026 or with no Fleet Vault."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("desktop must be an object or null")
    vault = value.get("vault_chrome")
    vault = vault if vault in VAULT_CHROME else None    # a later Mac's new word is none here, as key_generation's is
    return dict({k: _optional(value.get(k), bool)
                 for k in ("locked", "setup", "chrome", "extension", "browser", "chatgpt", "chatgpt_app", "bridge")},
                claude_account=desktop_account(value.get("claude_account")), vault_chrome=vault)


def desktop_account(value):
    """`claude_account` of a Mac's desktop reading (lifecycle.claude_account): {"email", "org"}, or None. Its words go
    into the manager's message and the owner's steps (mac_desktop_sweep), so a value that is not an email and an
    organization name of plain words is refused, as a wrong value of each other field of the reading is."""
    if value is None:
        return None
    if not isinstance(value, dict) or safe_email(value.get("email")) is None:
        raise ValueError("desktop claude_account must be an object with an email, or null")
    org = value.get("org")
    if org is not None and not (isinstance(org, str) and ORG_NAME.fullmatch(org)):
        raise ValueError("desktop claude_account org must be an organization name or null")
    return {"email": value["email"], "org": org}


def macos_update_status(value):
    """A Mac's reading of its own updates (lifecycle.macos_update): {"auto", "waiting"}, or None."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("macos_update must be an object or null")
    waiting = _optional(value.get("waiting"), str, 20)
    if waiting is not None and not re.fullmatch(r"\d+(\.\d+){0,3}", waiting):
        raise ValueError("macos_update waiting must be a macOS version or null")
    return {"auto": _optional(value.get("auto"), bool), "waiting": waiting}


def locked_versions_reading(value):
    """A helper's `locked_versions` ({runtime: [version]}, lifecycle's status): the versions of each runtime's locked
    app-server form that its code starts, or {} for anything else. A wrong shape gives {} and never refuses the report
    (an older or a newer helper keeps its broker and its deliveries)."""
    if not isinstance(value, dict) or len(value) > 8:
        return {}
    return {name: sorted({v for v in versions if isinstance(v, str) and RUNTIME_VERSION_FORM.fullmatch(v)})
            for name, versions in value.items()
            if name in RUNTIMES and isinstance(versions, list) and len(versions) <= 16}


RUNTIME_VERSION_FORM = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,6}")


def landlock_reading(value):
    """A helper's `landlock`: the Landlock ABI of its kernel, a whole number from 1, or None for anything else (no
    Landlock, an older helper, a wrong shape). helper_landlock reads it fail-closed."""
    return value if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 999 else None


def validate_status(data):
    """A helper's machine status report. Unknown fields are dropped; missing fields are null."""
    if not isinstance(data, dict):
        raise ValueError("status must be an object")
    rev = data.get("revision")
    if rev is not None and not (isinstance(rev, str) and REVISION.match(rev)):
        raise ValueError("Choose a valid saved version.")
    sec, rt, system, up, ways = (data.get(k) or {} for k in ("security", "runtime", "os", "update", "access"))
    if not all(isinstance(x, dict) for x in (sec, rt, system, up, ways)):
        raise ValueError("security, runtime, os, update and access must be objects")
    firewall = _optional(sec.get("firewall"), str, 20)
    if firewall not in (None, "active", "inactive"):
        raise ValueError("firewall must be active, inactive or null")
    state = _optional(up.get("state"), str, 20)
    if state not in (None, "waiting_idle", "updating", "failed"):
        raise ValueError("update state must be waiting_idle, updating, failed or null")
    upgraded = sec.get("upgraded_at")            # the server's own hardening (hubsetup.harden, server_watch_sweep)
    if upgraded is not None and not (isinstance(upgraded, (int, float)) and not isinstance(upgraded, bool)
                                     and math.isfinite(upgraded)):
        raise ValueError("upgraded_at must be a time or null")
    raw_os_up = sec.get("os_updates")
    os_updates = None
    if isinstance(raw_os_up, dict) and raw_os_up.get("state") in ("running", "done", "pending"):
        raw_at = raw_os_up.get("at")
        if raw_at is None or (isinstance(raw_at, (int, float)) and not isinstance(raw_at, bool) and math.isfinite(raw_at)):
            os_updates = {"state": raw_os_up["state"], "at": raw_at}
    vault = sec.get("vault")
    if vault is not None:
        if not isinstance(vault, dict):
            raise ValueError("vault must be an object or null")
        mode = _optional(vault.get("mode"), str, 10)
        if mode not in (None, "file", "broker", "none"):
            raise ValueError("vault mode must be file, broker, none or null")
        recipient, read_at = vault.get("broker_recipient"), vault.get("broker_read_at")
        if recipient is not None and not (isinstance(recipient, str) and AGE_RECIPIENT.fullmatch(recipient)):
            raise ValueError("broker_recipient must be an age public key or null")
        if read_at is not None and not (isinstance(read_at, (int, float)) and not isinstance(read_at, bool)
                                        and math.isfinite(read_at)):
            raise ValueError("broker_read_at must be a time or null")
        source = vault.get("broker_source")             # the SHA-256 of the broker's own program (vault_revision)
        if source is not None and not (isinstance(source, str) and re.fullmatch(r"[0-9a-f]{64}", source)):
            raise ValueError("broker_source must be a sha256 or null")
        place_key = vault.get("place_key")              # its own SSH key for a server (PLACE_PUBLIC): unused here
        if place_key is not None and not (isinstance(place_key, str) and PLACE_PUBLIC.fullmatch(place_key)):
            raise ValueError("place_key must be an ssh-ed25519 public key or null")
        # C11: what the agent's last read did not give (vault_read_missing). A damaged one is null, never a refusal of
        # the whole report, which would take the machine's broker and its deliveries with it.
        read_missing, names = vault.get("read_missing"), lambda v: isinstance(v, list) and len(v) <= 256 and all(
            isinstance(n, str) and ENV_NAME.fullmatch(n) for n in v)
        read_missing = dict({"missing": list(read_missing["missing"]),
                             "logins": [n for n in read_missing.get("logins") or [] if n in read_missing["missing"]]},
                            # the keys that the fleet made, which the vault gives only as a placeholder (vault.py read)
                            **({"made": [n for n in read_missing["made"] if n in read_missing["missing"]]}
                               if read_missing.get("made") else {})) \
            if isinstance(read_missing, dict) and names(read_missing.get("missing")) \
            and names(read_missing.get("logins") or []) and names(read_missing.get("made") or []) else None
        vault = {"mode": mode, "isolated": _optional(vault.get("isolated"), bool),       # shared broker callers:
                 "callers": _optional(vault.get("callers"), bool), "broker_recipient": recipient,
                 "broker_read_at": read_at, "creates": _optional(vault.get("creates"), bool),      # create_login
                 "captures": _optional(vault.get("captures"), bool),                                # save_key
                 "requests": _optional(vault.get("requests"), bool),                                # call_api
                 "deposits": _optional(vault.get("deposits"), bool),        # owner feature central_vault
                 "withdrawals": _optional(vault.get("withdrawals"), bool),  # owner feature central_vault
                 "replaces": _optional(vault.get("replaces"), bool),        # owner feature secret_replace
                 "made_keys": _optional(vault.get("made_keys"), bool),      # a made key only as a placeholder
                 "places": _optional(vault.get("places"), bool),            # vault.py `place`: unused here
                 "place_key": place_key, "broker_source": source, "read_missing": read_missing,
                 # package 7: a Mac vault's key generation; another value is null, never a refusal of the report
                 "key_generation": vault.get("key_generation") if type(vault.get("key_generation")) is int
                 and 0 < vault["key_generation"] < 1000 else None}
    features = data.get("features") or []
    # 128: a helper names each feature it has (lifecycle.FEATURES, 32 of them on 27 October 2026), and a report with
    # one name too many is refused whole, which takes the machine's broker and its deliveries with it. So this limit
    # rises in a release of its own, before a helper names more than the release before it takes: a rolled-back hub
    # refuses the longer list.
    if not isinstance(features, list) or len(features) > 128 or \
            not all(isinstance(f, str) and re.fullmatch(r"[a-z_]{1,40}", f) for f in features):
        raise ValueError("features must be a list of at most 128 names of a-z and _")
    settings = data.get("settings")
    if settings is not None and (
            not isinstance(settings, dict) or set(settings) != {"model", "effort", "can"}
            or not (settings["model"] is None or (isinstance(settings["model"], str) and MODEL_NAME.fullmatch(settings["model"])))
            or not (settings["effort"] is None or (isinstance(settings["effort"], str) and EFFORT_NAME.fullmatch(settings["effort"])))
            or not isinstance(settings["can"], list) or len(settings["can"]) > 8
            or not all(isinstance(c, str) and re.fullmatch(r"[a-z_]{1,20}", c) for c in settings["can"])):
        raise ValueError("settings must be {model, effort, can}")
    screen = data.get("screen_settings")
    if screen is not None and (
            not isinstance(screen, dict) or set(screen) != {"model", "effort"}
            or not (screen["model"] is None or (isinstance(screen["model"], str) and MODEL_NAME.fullmatch(screen["model"])))
            or not (screen["effort"] is None or (isinstance(screen["effort"], str) and EFFORT_NAME.fullmatch(screen["effort"])))):
        raise ValueError("screen_settings must be {model, effort}")
    legacy = data.get("legacy_windows")             # owner API 1.12
    if legacy is not None and (not isinstance(legacy, list) or len(legacy) > 64 or
                               not all(isinstance(w, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,40}", w) for w in legacy)):
        raise ValueError("legacy_windows must be a list of at most 64 window names")
    user = ways.get("user")
    if user is not None and not (isinstance(user, str) and SSH_USER.match(user)):
        raise ValueError("access.user must be a user name")
    uid = ways.get("uid")               # one OS user for each agent: the uid that reads this
    if uid is not None and (isinstance(uid, bool) or not isinstance(uid, int) or not 0 <= uid < 2 ** 32):
        raise ValueError("access.uid must be a user id")
    ran = data.get("agents")            # a server service's reading: the user each agent of its machine runs as
    if ran is not None and (not isinstance(ran, dict) or len(ran) > 64 or not all(
            isinstance(n, str) and AGENT_NAME.match(n) and isinstance(v, dict) and set(v) <= {"user", "uid"} and
            (v.get("user") is None or isinstance(v["user"], str) and SSH_USER.match(v["user"])) and
            (v.get("uid") is None or not isinstance(v["uid"], bool) and isinstance(v["uid"], int) and
             0 <= v["uid"] < 2 ** 32) for n, v in ran.items())):
        raise ValueError("agents must map at most 64 agents to {user, uid}")
    runtimes = data.get("runtimes")                 # owner feature runtime_switch
    if runtimes is not None and (not isinstance(runtimes, dict) or set(runtimes) - set(SWITCH_RUNTIMES) or
                                 not all(isinstance(r, dict) for r in runtimes.values())):
        raise ValueError("runtimes must map codex and claude to {version, signed_in}")
    kept = {}
    for n, r in (runtimes or {}).items():
        kept[n] = {"version": _optional(r.get("version"), str, 120), "signed_in": _optional(r.get("signed_in"), bool),
                   **renewal_kept(r)}
        update = runtime_update(r.get("update"))      # a helper from before the runtime updates sends none
        if update:
            kept[n]["update"] = update
    runtimes = kept if runtimes is not None else None
    other = data.get("other_runtime_windows")
    if other is not None and (not isinstance(other, list) or len(other) > 8 or
                              not all(isinstance(w, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,40}", w) for w in other)):
        raise ValueError("other_runtime_windows must be a list of at most 8 window names")
    # The hand-over of a manager switch (record_status): a list for each runtime of a manager's standing session
    # (fleet.start_handover), so also for a session of Grok, whose switch back to Claude or Codex hands it over.
    handover = data.get("manager_handover")
    if handover is not None and (not isinstance(handover, dict) or set(handover) - set(HANDOVER_RUNTIMES) or not all(
            isinstance(ids, list) and len(ids) <= HANDOVER_MAX and
            all(isinstance(i, int) and not isinstance(i, bool) and i > 0 for i in ids) for ids in handover.values())):
        raise ValueError(f"manager_handover must map {', '.join(HANDOVER_RUNTIMES)} to lists of at most "
                         f"{HANDOVER_MAX} message ids")
    return {"revision": rev, "screen_settings": screen, "screen_models": model_reading(data.get("screen_models")),
            "legacy_windows": legacy, "runtimes": runtimes, "other_runtime_windows": other,
            "owner_chat_bound": _optional(data.get("owner_chat_bound"), bool),
            "manager_bound": _optional(data.get("manager_bound"), bool), "manager_handover": handover,
            "os": {"name": _optional(system.get("name"), str), "kernel": _optional(system.get("kernel"), str),
                   "boot": _optional(system.get("boot"), str, 80)},
            "security": {"pending_security": _optional(sec.get("pending_security"), int),
                         "reboot_required": _optional(sec.get("reboot_required"), bool),
                         "firewall": firewall, "tailscale": _optional(sec.get("tailscale"), bool), "vault": vault,
                         "desktop": desktop_status(sec.get("desktop")),
                         # only what the helper sent: an older one sends none of the last four, a newer one leaves
                         # out a fact that it cannot read now (lifecycle.Lifecycle.security), and a null is a reading
                         **{k: v for k, v in (("unattended_upgrades", _optional(sec.get("unattended_upgrades"), bool)),
                                              ("ssh_keys_only", _optional(sec.get("ssh_keys_only"), bool)),
                                              ("npm_rule", _optional(sec.get("npm_rule"), bool)),
                                              ("memory_guard", _optional(sec.get("memory_guard"), bool)),
                                              ("restart_guard", _optional(sec.get("restart_guard"), bool)),
                                              ("upgraded_at", upgraded),
                                              ("os_updates", os_updates),
                                              ("macos_update", macos_update_status(sec.get("macos_update"))))
                            if k in sec}},
            "runtime": {"name": _optional(rt.get("name"), str, 40), "version": _optional(rt.get("version"), str, 120),
                        "signed_in": _optional(rt.get("signed_in"), bool), **renewal_kept(rt)},
            "update": {"state": state, "detail": _optional(up.get("detail"), str, 500)},
            "access": {"ssh": _optional(ways.get("ssh"), bool), "screen_sharing": _optional(ways.get("screen_sharing"), bool),
                       "user": user, **({"uid": uid} if uid is not None else {})},
            **({"agents": {n: v for n, v in ran.items() if n in (TEAM.get("agents") or {})}} if ran is not None
               else {}),
            "check": _optional(data.get("check"), int), "features": sorted(set(features)), "settings": settings,
            "locked_versions": locked_versions_reading(data.get("locked_versions")),
            "models": model_reading(data.get("models")), "verify": verify_items(data.get("verify")),
            "reading_age": reading_age_of(data.get("reading_age")),
            "landlock": landlock_reading(data.get("landlock")),
            "load": load_reading(data.get("load")), "use": use_reading(data.get("use")),
            # a server service's reading on Linux (plan 04): only where it sent them, as `agents`; the last start
            # check of a release of either machine (lifecycle.keep_start_check), only where it sent one of its shape;
            # the revision that a server service moves to now (server.Service.update), and the hub's revision that it
            # knew as it read (server.Service.reading), each a whole commit id or nothing
            **{k: v for k, v in (("browser", browser_status(data.get("browser"))),
                                 ("room", room_status(data.get("room"))),
                                 ("start_check", start_check_status(data.get("start_check"))),
                                 ("upkeep", upkeep_status(sec.get("upkeep"))),
                                 *((name, data[name] if isinstance(data.get(name), str) and
                                    COMMIT_ID.fullmatch(data[name]) else None) for name in ("updating", "heard")))
               if v is not None}}


