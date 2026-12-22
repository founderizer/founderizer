# hub/seam.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds Teams parts: the one
# seam of Core (TeamsHost).

import contextlib, functools, hashlib, lifecycle, os, re, refusal_words, releases, sqlite3, stat, sys


# ---------------------------------------------------------------- Teams parts: the one seam of Core
#
# Founderizer for Teams (teams-design-2-code-home.md, 3.2 and 3.4). The code of a paid part stands in Teams files of its
# own, teams_<name>.py, which are never published. A hub with a live licence gets them as one package beside its
# checkout, teams_dir()/<sha256>/, whose hash the lock of the running code names (TEAMS_LOCK, the file teams.lock of
# each published tree). This region is the one way from Core into that code:
#
# - Core asks for a part with teams_part("<feature>"). It is None while Teams is off (teams_on) or while this process
#   has not loaded the part's code, and with None Core does what it did before Teams.
# - Core calls a function of the part as part.<name>(...), only for a name of TEAMS_CALLS["<feature>"]. The Teams
#   function is <name>(H, ...): H is TEAMS_H, a TeamsHost: the hub's own names that it declares, read only. A
#   Teams file never imports hub.
# - A call runs in the caller's thread, under the caller's lock and inside the caller's transaction. A Teams function
#   that writes there calls H.in_transaction first, takes no lock and commits nothing. A Refusal of a part is answered
#   as Core's. A function that reaches the network or waits is never called under LOCK.
# - Only this region writes TEAMS_CODE and TEAMS_PARTS. teams_schema, the last term of build_schema, loads the Teams
#   files one time in a process, and only while teams_on(): so a fleet with no licence imports no Teams file, reads
#   no package and makes no new call.
#
# TEAMS_CALLS is one plain statement at the top level of this file, because publish.py's gate 9 reads it with ast to
# measure each part of a package against it, and test_publish.TeamsFiles holds that reading equal to the value here.

TEAMS_CALLS = {         # feature -> the names of the functions that Core calls of that part; each design adds its row
    # design 3, roles as sets of access (teams-design-3-role-sets.md, 3.9): a role's set into its people's records
    "role_sets": ("access_body", "set_write", "apply", "role_fields", "person_fields", "role_agents"),
    # design 4, the members' links (teams-design-4-members.md, 3.5): S1 start, S3 place, S6 handle, S7 handle_view,
    # S8 person_rows and link_rows, S9 join_check, join_rows and join_view (the item's `join`, D12), S10 ui_links,
    # S11 count, S13 work_note, S14 link_agents (D85: the count of the licence's poll, licence_users); W1 3.1,
    # active_links: a person's active links, the gate of a run of a duty with a person (w1_linked)
    "person_links": ("start", "place", "handle", "handle_view", "person_rows", "link_rows", "join_check", "join_rows",
                     "join_view", "ui_links", "ui_accounts", "count", "work_note", "link_agents",
                     # W1 piece 2 (UI-API.md 1.414): whether a person's app link can draw an own_work card
                     "own_work_app", "active_links"),
    # D87, D88 and D90, the company's name and logo (teams_company.py): company_view for GET /ui/company and for the
    # part person_links (`list` and `logo`), company_body and company_write for POST /ui/company; D149 and D150,
    # company_large: the large logo's value and PNG, for a member's `logo` of size 128 and for the join's wire
    "company": ("company_view", "company_body", "company_write", "company_large"),
}
# the tables of Teams data that stand in SCHEMA, dormant (teams-design-2, 3.2)
TEAMS_TABLES = ("role_sets", "person_links", "person_link_asks", "invite_codes", "invite_asks")
TEAMS_CODE = {}         # feature -> the module of a part that this process loaded (teams_take); empty in Core
TEAMS_LOAD = {}         # the one load of this process (teams_load): "lines", what failed in it; "finder", its finder
TEAMS_FOLDER = "teams"          # beside the records: the folder of an installed hub's packages (teams_folder)
TEAMS_DATA = "teams-data"       # beside the records: a part's own files, one folder for each feature (teams_data_dir)
TEAMS_DIR_VAR = "FLEET_TEAMS_DIR"       # main() writes teams_dir() into it, and only check_schema() reads it
TEAMS_FEATURE = re.compile(r"[a-z0-9_]{1,40}")      # the name of a part (J2), as its file's name holds it
# a statement of a part's SCHEMA: a table or an index that the part makes itself (publish.TEAMS_SCHEMA, the same rule)
TEAMS_STEP = re.compile(r"\s*CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX)\s+IF\s+NOT\s+EXISTS\s", re.I)


def teams_lock_here(folder=None):
    """The lock of this code, from the file teams.lock of its own folder (or of `folder`), or None: a tree with no lock
    (the source repository's), or a text that teamspack.read_lock refuses. It is read one time, at the import: a release
    moves the files of the folder before the hub restarts onto them, and the lock that counts is the one of the code
    that runs."""
    try:
        import teamspack
        with open(os.path.join(folder or CODE_DIR, "teams.lock"),
                  encoding="utf-8") as f:
            return teamspack.read_lock(f.read(4096))
    except Exception:           # also RecursionError: a text of deep JSON, which must not stop the import of the hub
        return None


TEAMS_LOCK = teams_lock_here()


from types import ModuleType            # the kinds of TeamsHost's names, as its annotations write them
from typing import Any, Callable


class TeamsHost:
    """The hub's side of the Teams seam (R16): the names of the hub that a Teams function reads through H, its first
    argument, each declared below with its kind, and no other. H.<name> is the hub's global <name> at the moment of the
    read, so also a name that a test patched. A name that is not declared here raises AttributeError, also where the
    hub has it: a Teams part reads only what Core gives it, gate 9 of publish.py (teams_fit) refuses a Teams file that
    reads another name, and a Teams part that needs one more is one more line here. AttributeError too for a declared
    name that the hub does not have. H is read only: a Teams function changes no global of the hub and puts no
    function in the place of another, so H.<name> = ... and del H.<name> raise."""
    __slots__ = ()
    # the records, their lock and the wake of the Teams threads
    DB: "sqlite3.Connection"
    LOCK: "TeamLock"
    TEAMS_WAKE: "threading.Condition"
    TEAMS_WAKES: "dict[str, int]"
    # values and the refusal of Core
    ACT_ID: "re.Pattern[str]"
    ACT_OPTIONS_MOST: "int"
    BUILT_IN_ACCOUNT: "str"
    BUILT_IN_APP: "str"
    CFG: "dict[str, Any]"
    CHAT_SECRET_HELD: "str"
    CHAT_TEXT_MAX: "int"
    CHAT_TEXT_ONLY: "str"
    CHAT_TOO_LONG: "str"
    DRAFT_SENDING: "str"
    JOIN_ENDED: "str"
    JOIN_KIND: "str"
    NEED_CLOSED_BY: "str"
    OWN_WORK_KINDS: "tuple[str, ...]"
    PERSON_AGENTS_MAX: "int"
    PERSON_DAY_LIMIT: "str"
    Refusal: "type[Refusal]"
    SEALED_PREFIX: "str"
    TERMINAL: "tuple[str, ...]"
    WORK_OPENED: "str"
    # functions of Core
    accounts: "Callable[..., Any]"
    act_press_rows: "Callable[..., Any]"
    act_pressed: "Callable[..., Any]"
    agent_introduced: "Callable[..., Any]"
    agent_name: "Callable[..., Any]"
    agents: "Callable[..., Any]"
    chat_command: "Callable[..., Any]"
    contact_reach: "Callable[..., Any]"
    contacts_v2: "Callable[..., Any]"
    conversation_sessions_end: "Callable[..., Any]"
    conversation_works: "Callable[..., Any]"
    cut_whole: "Callable[..., Any]"
    day_start: "Callable[..., Any]"
    draft_outcome: "Callable[..., Any]"
    draft_send: "Callable[..., Any]"
    draft_sends_run: "Callable[..., Any]"
    emit: "Callable[..., Any]"
    entitlement_keys: "Callable[..., Any]"      # read only: the keys that sign a member account's grant keys
    google_key_ready: "Callable[..., Any]"
    google_sweep: "Callable[..., Any]"
    hand_refused: "Callable[..., Any]"
    in_transaction: "Callable[..., Any]"
    licence_limit: "Callable[..., Any]"         # read only: the one licence seat ceiling (Gap 1)
    licence_users: "Callable[..., Any]"         # read only: the count of the account bind's seat check and roster
    links_gone_rows: "Callable[..., Any]"
    log: "Callable[..., Any]"
    log_row: "Callable[..., Any]"
    mask_secrets: "Callable[..., Any]"
    now: "Callable[..., Any]"
    outside_bind_allowed: "Callable[..., Any]"
    own_work_answer_rows: "Callable[..., Any]"
    own_work_before: "Callable[..., Any]"
    own_work_command: "Callable[..., Any]"
    own_work_on: "Callable[..., Any]"
    own_work_runs_stop: "Callable[..., Any]"
    own_work_view: "Callable[..., Any]"
    owner_device_at: "Callable[..., Any]"
    owner_pings_now: "Callable[..., Any]"
    people_day_full: "Callable[..., Any]"
    person_agent_view: "Callable[..., Any]"
    person_agents: "Callable[..., Any]"
    person_agents_rows: "Callable[..., Any]"
    person_repo_ref: "Callable[..., Any]"       # Local Work Bridge, Wave 3: a member's handed-off branch, checked
    person_route: "Callable[..., Any]"
    person_scope: "Callable[..., Any]"
    person_scope_body: "Callable[..., Any]"
    person_scope_rows: "Callable[..., Any]"
    ping_need: "Callable[..., Any]"
    print_fault: "Callable[..., Any]"
    read_row: "Callable[..., Any]"
    read_rows: "Callable[..., Any]"
    release_channel: "Callable[..., Any]"
    request_hand: "Callable[..., Any]"
    scope_view: "Callable[..., Any]"
    sealed_read: "Callable[..., Any]"
    sealed_write: "Callable[..., Any]"
    secret_hit: "Callable[..., Any]"
    set_aside: "Callable[..., Any]"
    setting: "Callable[..., Any]"
    sql_step: "Callable[..., Any]"
    standing_person_rows: "Callable[..., Any]"  # ends standing items when a member is ended and blocked (audit Bug B)
    teams_data_dir: "Callable[..., Any]"
    teams_licence: "Callable[..., Any]"
    teams_part: "Callable[..., Any]"
    tasks_repo_refs: "Callable[..., Any]"       # Local Work Bridge, Wave 3: a member's jobs' pushed commits (`work`)
    transaction: "Callable[..., Any]"
    unused_id: "Callable[..., Any]"
    # modules that the hub imports
    lifecycle: "ModuleType"
    refusal_words: "ModuleType"
    releases: "ModuleType"
    sqlite3: "ModuleType"

    def __getattr__(self, name):
        if name not in TEAMS_HOST_NAMES:
            raise AttributeError(f"the hub gives a Teams part no name {name} (TeamsHost)")
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(f"the hub has no name {name}") from None

    def __setattr__(self, name, value):
        raise AttributeError(f"H is read only: a Teams part changes no name of the hub ({name})")

    def __delattr__(self, name):
        raise AttributeError(f"H is read only: a Teams part changes no name of the hub ({name})")

    def __repr__(self):
        return "<the hub's names>"


TEAMS_HOST_NAMES = frozenset(TeamsHost.__annotations__)     # what H gives, read once
TEAMS_H = TeamsHost()


class TeamsPart:
    """One loaded part, as Core calls it (teams_part): part.<name>(a, b) calls the part's own <name>(H, a, b), with
    TEAMS_H as H, and only for a name of TEAMS_CALLS[feature]. Any other name raises AttributeError, also when the
    part's file has a function of that name, so a call that Core does not declare fails in the tests of Core and not
    first on a customer's hub (gate 9 of publish.py measures each part against TEAMS_CALLS)."""
    __slots__ = ("_feature", "_module")

    def __init__(self, feature, module):
        self._feature, self._module = feature, module

    def __getattr__(self, name):
        if name not in TEAMS_CALLS.get(self._feature, ()):
            raise AttributeError(f"{name} is no call of the Teams part {self._feature} (TEAMS_CALLS)")
        return functools.partial(getattr(self._module, name), TEAMS_H)


def teams_part(feature, need=False):
    """The Teams part `feature`, a TeamsPart, or None while Teams is off (teams_on) or while this process has not
    loaded the part's code: with None, Core does what it did before Teams. need=True is for a place where only the
    part can do the work (a Teams field of a write): in place of None, design 1's refusal, teams_off while the fleet
    has no Teams and teams_part_missing while it has Teams and this hub has not loaded the part (need_teams). With no
    loaded part and no need, it reads nothing."""
    module = TEAMS_CODE.get(feature)
    if module is not None and teams_on():
        return TeamsPart(feature, module)
    if need:
        need_teams(part_there=False)
    return None


def links_start():
    """main()'s one line of the Teams part person_links (design 4, S1): the part read now, never a copy, starts its
    three daemon threads (B9 added the one of member pings) and returns at once; with no part, nothing. Each fault of
    it goes to print_fault() and one line, so the hub's start never stops or waits for a part."""
    try:
        links = teams_part("person_links")
        if links:
            links.start()
    except Exception:           # a fault of a part never stops or holds the hub's start
        print_fault()
        print("WARNING: the Teams part person_links did not start its threads; the hub runs without them.", flush=True)


def teams_dir():
    """The folder of this hub's Teams packages, or None. main() gives one only to a hub that installed_hub() knows
    (`teams` beside its records: ~/.fleet/teams) or that was started with --teams-dir (teams_folder), and
    check_schema() takes the one of the hub whose update runs it, from TEAMS_DIR_VAR. A hub with none (each hub of a
    test, of selftest.py and of a scratch run) loads no Teams code (teams_schema)."""
    return CFG.get("teams_dir") or None


def teams_folder(given):
    """main()'s teams_dir(): the folder `given` (--teams-dir); else `teams` beside the records of a hub that
    installed_hub() knows; else None. It writes the folder into TEAMS_DIR_VAR, for the schema check of a release, which
    runs the new code in a child of this hub; and it takes the folder of another hub out of it, so that no child of
    this hub finds a folder that is not this hub's."""
    if given:
        folder = os.path.abspath(os.path.expanduser(given))
    elif installed_hub():
        folder = os.path.join(os.path.dirname(os.path.abspath(os.path.expanduser(CFG["db_path"]))), TEAMS_FOLDER)
    else:
        folder = None
    CFG["teams_dir"] = folder
    if folder:
        os.environ[TEAMS_DIR_VAR] = folder
    else:
        os.environ.pop(TEAMS_DIR_VAR, None)
    return folder


def owner_folder(path, what, parent_link=False):
    """True when `path` is a real folder of the hub's user, now with mode 700: made (os.mkdir, mode 700) where no name
    is, and its mode set with no path that a swap of the name can send to another folder, also on a folder that its
    owner cannot read (mode 300). Linux: a descriptor of the name itself (O_PATH, O_DIRECTORY, O_NOFOLLOW), checked by
    fstat, and the chmod through /proc/self/fd. A Mac, which has no O_PATH: the folder's own descriptor through its
    parent's (O_DIRECTORY, O_NOFOLLOW), fstat and fchmod; the parent is opened with no follow of a link, but with
    parent_link true (teams-data/, whose parent is the folder of the records, which can be a link that the hub's user
    made: a ~/.fleet moved to another disk); for a folder that its owner cannot read, an lstat of the name
    in the parent and a chmod there that follows no link (a chmod of a user who is not root changes only that user's
    own files), where this system's chmod has that form (else nothing changes, and one line of the log says so, once
    in this process). Each change of a mode writes one line of the hub's log, with `what` (the folder's words) and
    the mode that it had, so that a party that loosens it again leaves a trace. A symbolic link (also one to nothing),
    a file, another owner's folder, or an OSError, a NotImplementedError or a ValueError at any step (the look, the
    mkdir, the open, the stat, the chmod) changes nothing more, raises nothing, and gives False; a fault of the log's
    write raises nothing either."""
    parent, name = os.path.split(path)
    for _ in range(2):              # a name that another process made between the look and the mkdir: look again
        try:
            os.lstat(path)
        except FileNotFoundError:
            try:
                os.mkdir(path, 0o700)
            except FileExistsError:
                continue
            except OSError:
                return False
        except OSError:
            return False
        try:
            if hasattr(os, "O_PATH"):
                fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                        return False
                    had = stat.S_IMODE(st.st_mode)
                    if had != 0o700:
                        os.chmod(f"/proc/self/fd/{fd}", 0o700)
                finally:
                    os.close(fd)
            else:
                follow = 0 if parent_link else os.O_NOFOLLOW
                fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | follow)
                try:
                    try:        # the folder's own descriptor, through its parent's, and fchmod
                        own = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    except PermissionError:     # a folder that its owner cannot read (mode 300): by its name
                        own = None
                    if own is not None:
                        try:
                            st = os.fstat(own)
                            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                                return False
                            had = stat.S_IMODE(st.st_mode)
                            if had != 0o700:
                                os.fchmod(own, 0o700)
                        finally:
                            os.close(own)
                    else:
                        if not (os.chmod in os.supports_dir_fd and os.chmod in os.supports_follow_symlinks):
                            owner_folder_said(f"the hub cannot set the mode of {what}: this system's chmod has no "
                                              f"form that follows no link")
                            return False
                        st = os.lstat(name, dir_fd=fd)
                        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                            return False
                        had = stat.S_IMODE(st.st_mode)
                        if had != 0o700:    # a chmod of a user who is not root changes only that user's own files
                            os.chmod(name, 0o700, dir_fd=fd, follow_symlinks=False)
                finally:
                    os.close(fd)
        except (OSError, NotImplementedError, ValueError):     # a chmod form that this system lacks, or ENOTSUP
            return False
        if had != 0o700:
            owner_folder_said(f"set {what} to 700 (it was {had:o})", again=True)
        return True
    return False


OWNER_FOLDER_SAID = set()       # the lines of owner_folder that are said once in this process


def owner_folder_said(line, again=False):
    """One line of the hub's log for owner_folder, inside the caller's transaction when one is open; with again False,
    once in this process."""
    if not again and line in OWNER_FOLDER_SAID:
        return
    OWNER_FOLDER_SAID.add(line)
    try:            # the line never makes the call raise (a fault of the records, a lock that went)
        with contextlib.nullcontext() if getattr(TX, "open", 0) else transaction():
            log_row("hub", line)
    except Exception:
        print_fault()


def teams_data_dir(feature):
    """The folder of the part `feature`'s own files (a key file of design 4): `teams-data/<feature>/` beside the hub's
    records, mode 700, made when it is not there (owner_folder, for teams-data/ and then for the part's folder). It is
    no folder of a package: no release, no cancel and no step of the seam removes it. A name there that is a symbolic
    link, a file or another owner's folder changes nothing and raises nothing: the path comes back, and the caller's
    own look of its files decides (a part's read then waits, or gives the mode's problem). ValueError for a name that
    is no part's name; RuntimeError for a process that keeps no records in a folder (CFG["db_path"]: the schema check
    of a release has none, so a part's migrate does not use it)."""
    if not isinstance(feature, str) or not TEAMS_FEATURE.fullmatch(feature):
        raise ValueError(f"{feature!r} is no name of a Teams part")
    records = CFG.get("db_path")
    if not records:
        raise RuntimeError("this process keeps no records in a folder, so a Teams part has no folder of its own here")
    root = os.path.join(os.path.dirname(os.path.abspath(os.path.expanduser(records))), TEAMS_DATA)
    folder = os.path.join(root, feature)
    if owner_folder(root, "the folder of the Teams parts' files", parent_link=True):
        owner_folder(folder, f"the folder of the Teams part {feature}")
    return folder


def teams_take(module):
    """One imported Teams file into the seam. None when it is taken, or when it is a file that a part imports (no
    FEATURE); else the line that says why it is no part, and it gets no entry. A part's FEATURE is a key of TEAMS_CALLS,
    the file has a function for each name of that row, `listed` (J2's own condition of the part, called with H) is a
    function when the file has one, SCHEMA is a tuple of CREATE TABLE or CREATE INDEX IF NOT EXISTS when it has one,
    `migrate` (its later steps, migrate(H)) is a function when it has one, and no other file is that part already. A
    taken part gets its entry in TEAMS_CODE and in design 1's TEAMS_PARTS: its condition, or None for none."""
    feature = getattr(module, "FEATURE", None)
    if feature is None:
        return None
    name = getattr(module, "__file__", None) or f"{getattr(module, '__name__', 'a module')}.py"
    listed, schema, steps = (getattr(module, one, None) for one in ("listed", "SCHEMA", "migrate"))
    if not isinstance(feature, str) or feature not in TEAMS_CALLS:
        why = f"its FEATURE {feature!r} is no part that this code calls (TEAMS_CALLS)"
    elif TEAMS_CODE.get(feature, module) is not module:
        why = f"the part {feature} again, which {TEAMS_CODE[feature].__name__} is already"
    elif any(not callable(getattr(module, one, None)) for one in TEAMS_CALLS[feature]):
        lacks = [one for one in TEAMS_CALLS[feature] if not callable(getattr(module, one, None))]
        why = f"no function {', '.join(lacks)}, which Core calls of the part {feature} (TEAMS_CALLS)"
    elif listed is not None and not callable(listed):
        why = "its listed is no function"
    elif schema is not None and not (isinstance(schema, (tuple, list)) and all(
            isinstance(one, str) and TEAMS_STEP.match(one) for one in schema)):
        why = "its SCHEMA is no tuple of CREATE TABLE or CREATE INDEX IF NOT EXISTS"
    elif steps is not None and not callable(steps):
        why = "its migrate is no function"
    else:
        TEAMS_CODE[feature] = module
        TEAMS_PARTS[feature] = (lambda: bool(listed(TEAMS_H))) if listed is not None else None
        return None
    return f"The Teams part {os.path.basename(name)} did not load: {why}"


class TeamsFiles:
    """The finder and the loader of the Teams files of one load (teams_load), at the front of sys.meta_path. A name of
    those files gets a module made from its text, compiled here; no other name is found here. So a Teams file can
    import another one, the code that runs is the text whose hash was checked, and Python reads and writes no compiled
    file in the package's folder: teamspack.folder_pack leaves __pycache__ out, so no hash covers it."""

    def __init__(self, folder, texts):
        self.folder, self.texts = folder, dict(texts)

    def find_spec(self, name, path=None, target=None):
        if path is not None or name not in self.texts:
            return None
        import importlib.util
        return importlib.util.spec_from_loader(name, self, origin=os.path.join(self.folder, name + ".py"))

    def create_module(self, spec):
        return None                     # Python's own module

    def exec_module(self, module):
        module.__file__ = os.path.join(self.folder, module.__name__ + ".py")
        exec(compile(self.texts[module.__name__], module.__file__, "exec", dont_inherit=True), module.__dict__)

    def get_source(self, name):
        return self.texts.get(name)     # the lines of a traceback, also after the folder is gone


def teams_files():
    """(the folder, {module name: text}) of the Teams Python files that this process may load, or None (teams_load).
    They are the files of the package that TEAMS_LOCK names, in teams_dir(), read one time: the bytes must have the
    lock's SHA-256, and the texts are those of the bytes that were checked. A rig of the source repository that was
    started with --teams-source takes the Teams files of this code's own folder instead, while that folder holds no
    lock (the source repository's tree). A tree with a lock (a published one) takes its Teams code only as the package
    of its lock, with the flag as with none. None for no folder, a lock that names no Python file (each release from
    P1 on, until a part ships), and a package that is not on the disk or not whole."""
    import teamspack
    if CFG.get("teams_source") and TEAMS_LOCK is None:
        folder, texts = CODE_DIR, {}
        for name in sorted(os.listdir(folder)):
            if name.endswith(".py") and teamspack.NAME.fullmatch(name):
                with open(os.path.join(folder, name), encoding="utf-8") as f:
                    texts[name[:-3]] = f.read()
        return folder, texts
    root, lock = teams_dir(), TEAMS_LOCK
    if not root or lock is None or not lock["files"]:
        return None
    folder = os.path.join(root, lock["sha256"])
    if os.path.islink(folder) or not os.path.isdir(folder):
        return None
    try:
        data = teamspack.folder_pack(folder)
        if hashlib.sha256(data).hexdigest() != lock["sha256"]:
            return None
        files = teamspack.unpacked(data)
    except (OSError, ValueError):
        return None
    return folder, {name[:-3]: text for name, text in files.items() if name.endswith(".py")}


def teams_load():
    """The Teams files of this process, imported one time in the order of their names (teams_files, TeamsFiles), each
    given to teams_take; and the lines of what failed: a file whose import raised, and a line of teams_take. The other
    files load on. No files: nothing, and no line, so a fleet whose package is not there runs Core."""
    if "lines" in TEAMS_LOAD:
        return TEAMS_LOAD["lines"]
    lines = TEAMS_LOAD["lines"] = []
    found = teams_files()
    if not found:
        return lines
    import importlib
    finder = TEAMS_LOAD["finder"] = TeamsFiles(*found)
    sys.meta_path.insert(0, finder)
    for name in sorted(finder.texts):
        try:
            module = importlib.import_module(name)
        except (Exception, SystemExit) as e:        # a part that ends its own import stops no start either
            lines.append(f"The Teams part {name}.py did not load: {type(e).__name__}: {e}"[:400])
            continue
        if getattr(module, "__loader__", None) is not finder:
            lines.append(f"The Teams part {name}.py did not load: this process holds another module of that name")
            continue
        try:
            said = teams_take(module)
        except (Exception, SystemExit) as e:        # a module __getattr__ that raises, for one
            said = f"The Teams part {name}.py did not load: {type(e).__name__}: {e}"[:400]
        if said:
            lines.append(said)
    return lines


def teams_steps():
    """The schema steps of each loaded part, after Core's own: its SCHEMA, each statement with sql_step, then its
    migrate(H), which gives the lines of what the records refused. The lines of what failed. A part with a line leaves
    TEAMS_CODE and TEAMS_PARTS, so that Core does what it did before Teams in its place, and its table is never read
    in a form that the records refused. Each statement and migrate are held to any exception, because sql_step takes
    only sqlite3.Error: two statements in one string are sqlite3.Warning before Python 3.12, and a migrate can raise
    anything, SystemExit too."""
    problems = []
    for feature, module in sorted(TEAMS_CODE.items()):
        own = []
        for statement in getattr(module, "SCHEMA", None) or ():
            try:
                sql_step(statement, own)
            except Exception as e:
                own.append(f"{' '.join(statement.split())[:160]}: {type(e).__name__}: {e}"[:300])
        steps = getattr(module, "migrate", None)
        if steps is not None:
            try:
                said = steps(TEAMS_H)
                own += [str(one) for one in said] if isinstance(said, (list, tuple)) else \
                    [f"its migrate gave {type(said).__name__}, and no list of lines"]
            except (Exception, SystemExit) as e:
                own.append(f"its migrate raised {type(e).__name__}: {e}"[:300])
        if own:
            TEAMS_CODE.pop(feature, None)
            TEAMS_PARTS.pop(feature, None)
            name = os.path.basename(getattr(module, "__file__", None) or f"{module.__name__}.py")
            problems += [f"The Teams part {name} did not load: {one}" for one in own]
    return problems


def teams_schema():
    """The last term of build_schema(): the Teams parts of this code and their steps, and the lines of what failed
    (teams_load, teams_steps), which /ui/health shows in its warning `schema` and which refuse a release in its schema
    check. It raises nothing. A hub with no teams_dir() and no --teams-source (each hub of a test, of selftest.py and
    of a scratch run) does nothing here, and so does a hub while teams_on() is false: a fleet with no licence, with a
    token of the old shop or with a licence that the signed word ended reads no package and imports no Teams file, and
    build_schema gives it what it gave before the seam."""
    if not (teams_dir() or CFG.get("teams_source")):
        return []
    try:
        if not teams_on():
            return []
    except sqlite3.Error:               # the entitlement's table or column that the records refused: migrate's line
        return []
    except Exception:                   # any other fault of the read: the hub runs Core, and the fault is recorded
        print_fault()
        return []
    try:
        said = list(teams_load()) + teams_steps()
    except (Exception, SystemExit) as e:    # a fault of the seam itself stops no start, and the hub runs Core: no part
        TEAMS_CODE.clear()                  # stays whose steps did not run
        TEAMS_PARTS.clear()
        print_fault()
        said = [f"The Teams parts did not load: {type(e).__name__}: {e}"[:400]]
    # in characters that each print and log can write: a lone surrogate of a part's text would stop main()'s print
    return [one.encode("utf-8", "replace").decode("utf-8") for one in said]
