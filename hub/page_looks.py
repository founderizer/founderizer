# hub/page_looks.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds what this hub asks
# before it opens an artifact: the signature of a shipped starter, the look at the files of the newest version, and
# which artifacts it does not know or refuses. The records and the tools of artifacts stand in hub/integrations.py.

import collections, hashlib, hmac, json, os, re, threading, types


# pages.layout_locked says one thing: this artifact is a starter that Founderizer ships, with a layout that Founderizer
# signed. It never means "a shared app", and an agent's own app needs no signature for anything. Only the install of a
# starter sets it, and this release has no such install yet, so no code sets it (test_private_spaces_slice0).
#
# The public keys of those layouts: {blueprint_key_id: the 32 bytes of an Ed25519 public key}. A constant of the code
# and nothing else: no setting, no variable of the environment, no file and no row adds a key. It is empty until the
# owner decides who holds the first private key, so until then this hub refuses every artifact with a locked layout.
BLUEPRINT_TRUSTED_KEYS = types.MappingProxyType({})
BLUEPRINT_PURPOSE = "founderizer-blueprint-v1"      # signed with the rest: no other signature of ours reads as this one
BLUEPRINT_JSON = types.MappingProxyType({"sort_keys": True, "separators": (",", ":"), "ensure_ascii": False,
                                         "allow_nan": False})
BLUEPRINT_SIG = re.compile(r"[0-9a-f]{128}")
BLUEPRINT_VERDICTS_MOST = 512
BLUEPRINT_VERDICTS = collections.OrderedDict()      # what page_blueprint_ok proved in this process, the oldest first
BLUEPRINT_VERDICTS_LOCK = threading.Lock()


def blueprint_json(value):
    """The one canonical form of `value`, as bytes: UTF-8 JSON with sorted keys, no spaces and no escapes of letters.
    A ValueError for a value that does not read back as itself: NaN, or a key that is no text (1 and "1" would be one
    key twice)."""
    raw = json.dumps(value, **BLUEPRINT_JSON).encode("utf-8")
    if blueprint_read(raw) != value:
        raise ValueError("this value has no canonical form")
    return raw


def blueprint_read(raw):
    """The value of canonical bytes (blueprint_json). A ValueError for bytes in any other form, and for an object that
    holds one key twice, of which each reader could take another value."""
    def once(pairs):
        if len({name for name, _ in pairs}) != len(pairs):
            raise ValueError("a key stands twice in one object")
        return dict(pairs)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=once)
    if json.dumps(value, **BLUEPRINT_JSON).encode("utf-8") != raw:
        raise ValueError("these bytes are not in the canonical form")
    return value


def blueprint_payload(blueprint_id, blueprint_version, kit_major, shipped_schema_sha256, files):
    """The bytes that the signature of a layout signs. `files`: (path, SHA-256 hex) of each file of the version,
    strings.json with the others. The kit is not part of it: the hub serves kit/ from its own files, so a kit/ path
    among `files` is a ValueError, as is each part that is missing or not of its form."""
    for name in (blueprint_id, blueprint_version):
        if not isinstance(name, str) or not name:
            raise ValueError("a signed layout has an id and a version")
    if not isinstance(kit_major, int) or isinstance(kit_major, bool) or kit_major < 1:
        raise ValueError("kit_major is a whole number from 1")
    rows = sorted([path, sha256] for path, sha256 in files)
    for path, sha256 in rows:
        if page_path_reserved(path) or not page_path_valid(path):
            raise ValueError("a signed layout holds no such path")
        if not page_sha(sha256):
            raise ValueError("a file of a signed layout has its SHA-256")
    if not rows or len({path for path, _ in rows}) != len(rows):
        raise ValueError("a signed layout has files, each path once")
    if not page_sha(shipped_schema_sha256):
        raise ValueError("a signed layout has the SHA-256 of its schema")
    return blueprint_json({"purpose": BLUEPRINT_PURPOSE, "blueprint_id": blueprint_id,
                           "blueprint_version": blueprint_version, "kit_major": kit_major,
                           "shipped_schema_sha256": shipped_schema_sha256, "files": rows})


def page_blueprint_ok(row, ver, *, trusted_keys=None):
    """True when version `ver` (a row of page_versions) of the locked artifact `row` (a row of pages), a starter that
    Founderizer ships, is the layout that a trusted key signed: by the files that the version has now, or by `files` of
    `ver`, the rows that its caller read and serves (page_version_files). It writes no row. `trusted_keys` is for the
    tests alone, which pass their own keys here: no call of the hub's gives it (test_private_spaces_slice0).

    The order is the rule. First the key: an id that is not in the ring is refused before anything that an earlier
    check proved is read, so a key that a release drops stops at once. Then the sizes, which the signature does not
    hold: one that is no whole number from 0 is no size of a file. Then the hash of the layout, computed again from
    the stored files at each check, never taken from the row. Then Ed25519, by our own code and by this machine's
    OpenSSL (releases): a verdict of theirs is kept for the process under everything that it was about, with the
    version and the digest of its files, so a row that copies the hash, the key and the signature of another version
    finds nothing.

    OpenSSL is a program and can take half a minute, so no signature is checked under LOCK or in a transaction: there
    only a kept verdict counts, and without one the answer is None: nobody looked, which is no yes. A caller that holds
    LOCK gives its artifact to pages_shown before it takes LOCK (ui_page_rows_post, page_blueprints_ahead)."""
    ring = BLUEPRINT_TRUSTED_KEYS if trusted_keys is None else trusted_keys
    key_id, sig, claimed = ver["blueprint_key_id"], ver["blueprint_sig"], ver["blueprint_sha256"]
    if not key_id or key_id not in ring:
        return False
    if not isinstance(sig, str) or not BLUEPRINT_SIG.fullmatch(sig) or not isinstance(claimed, str):
        return False
    public = bytes(ring[key_id])
    files = [[f["path"], f["sha256"], f["size"]] for f in (ver["files"] if "files" in ver.keys() else db_read(
        "SELECT path, sha256, size FROM page_files WHERE version_id=? ORDER BY path", (ver["id"],)))]
    if any(not isinstance(size, int) or isinstance(size, bool) or size < 0 for _, _, size in files):
        return False
    try:
        files_digest = hashlib.sha256(blueprint_json(files)).hexdigest()
        payload = blueprint_payload(row["blueprint_id"], ver["blueprint_version"], ver["kit_major"],
                                    ver["shipped_schema_sha256"], [(path, sha256) for path, sha256, _ in files])
    except (TypeError, ValueError):
        return False
    sha = hashlib.sha256(payload).hexdigest()
    if not claimed.isascii() or not hmac.compare_digest(sha, claimed):
        return False
    proved = (ver["id"], files_digest, sha, key_id, sig, public)
    with BLUEPRINT_VERDICTS_LOCK:
        if proved in BLUEPRINT_VERDICTS:
            BLUEPRINT_VERDICTS.move_to_end(proved)
            return True
    try:
        held("page_blueprint_ok")
        return None
    except RuntimeError:
        pass
    if getattr(TX, "open", 0):
        return None
    signature = bytes.fromhex(sig)
    if not (releases.verify_signature(public, payload, signature) and
            releases.openssl_agrees(public, payload, signature)):
        return False
    with BLUEPRINT_VERDICTS_LOCK:
        BLUEPRINT_VERDICTS[proved] = True
        while len(BLUEPRINT_VERDICTS) > BLUEPRINT_VERDICTS_MOST:
            BLUEPRINT_VERDICTS.popitem(last=False)
    return True


def page_version_shown(row, ver):
    """True when this hub may serve version `ver` (its row of page_versions, None when there is none) of artifact
    `row`: a kit that it has (HUB_MAX_KIT_MAJOR), and for a shipped starter a signature that holds (page_blueprint_ok,
    whose None goes on). An artifact with no version yet shows as before, but not a locked one."""
    if ver is None:
        return row["layout_locked"] == 0
    return ver["kit_major"] in range(1, HUB_MAX_KIT_MAJOR + 1) and (
        row["layout_locked"] == 0 or page_blueprint_ok(row, ver))


PageLook = collections.namedtuple("PageLook", ("words", "version", "marks"))
PAGE_LOOKS = 3                  # how often a write of a row looks at an artifact that changes each time before it


def page_look(row):
    """A PageLook at the artifact `row` (a row of pages): `words` for who opens, reads or writes it while this hub does
    not hold its newest version whole (page_own_files, and its kit: page_version_kit), or None; the row id of that
    version; and {the place of each of its files in the store: its mark}. It reads files, so never under LOCK: who
    writes under LOCK looks before, and asks there whether the look still holds (page_look_holds).

    A copy of the fleet leaves such an artifact out and a restore names it (pages_short), and both say that it stays
    closed until its agent writes a new version: so no app opens a part of it, and nobody works on its rows with a page
    that is broken. The keeper's write_page, share_page and end_page do not ask this, nor does the wait of an app for
    the new version. The look reads what is there, and no mark in the records, so files that come back open the
    artifact again. An ended one opens no more, and its rows are all that is left of it, so it is not asked. The row of
    an artifact comes with its first version (t_write_page), so one that names no version is damaged too. Nobody writes
    a new version of a locked layout, so one with a kit that no release of this hub brought says what opens it."""
    if row["ended"] is not None:
        return PageLook(None, None, {})
    ver = db_read_one(f"SELECT v.id, {PAGE_COUNT_SQL} AS own_files, {page_kit_sha_sql('v.kit_sha256')} AS kit_sha256 "
                      "FROM page_versions v WHERE v.page=? AND v.version=? AND v.version>=1",
                      (row["id"], row["current_version"])) if type(row["current_version"]) is int else None
    if ver is None:
        return PageLook(PAGE_FILES_GONE, None, {})
    marks = {}

    def there(sha, size):
        mark = marks[os.path.join(page_dir_path(), sha)] = page_there(sha, size)
        return mark is not None
    if page_own_files(db_read(PAGE_FILES_SQL, (ver["id"],)), ver["own_files"], there) is None:
        return PageLook(PAGE_FILES_GONE, ver["id"], {})
    kit, locked = ver["kit_sha256"], row["layout_locked"] != 0
    closed = None if kit and page_version_kit(kit, locked) else page_kit_missing(kit, locked)
    return PageLook(closed, ver["id"], marks)


def page_look_holds(look, row):
    """Under LOCK, right before what `look` was made for: True when it is still true of the artifact `row`, as the
    records have it now. Its newest version is the one that the look read, and each of its files is still the one of
    its mark (store_still): one look at the disk for each, and no read of a file. False with no look."""
    if look is None:
        return False
    ver = read_row("SELECT id FROM page_versions WHERE page=? AND version=? AND version>=1",
                   (row["id"], row["current_version"])) if type(row["current_version"]) is int else None
    return (ver["id"] if ver else None) == look.version and all(
        store_still(path, mark) for path, mark in look.marks.items())


def page_closed(row):
    """page_look's words for the artifact `row`, or None: for a route that holds no LOCK."""
    return page_look(row).words


def pages_unknown(rows):
    """The ids of those of `rows` (whole rows of pages) that hold something that this release does not know: an epoch or
    a part of a declaration (page_newer), a share of a level that it does not know there (PAGE_SHARE_LEVELS), or a
    version of a kit that it does not have, the current one or another. A newer release made that version, and this one
    does not know what that release has beside it, also where an older version is the current one again."""
    unknown = {row["id"] for row in rows if page_newer(row)}
    epochs = {row["id"]: row["epoch"] for row in rows if row["id"] not in unknown}
    for some in id_lists(epochs):
        marks = ",".join("?" * len(some))
        unknown.update(share["page"] for share in db_read(
            f"SELECT page, level FROM page_shares WHERE page IN ({marks})", some)
            if share["level"] not in PAGE_SHARE_LEVELS.get(epochs[share["page"]], ()))
        unknown.update(ver["page"] for ver in db_read(
            f"SELECT page, kit_major FROM page_versions WHERE page IN ({marks})", some)
            if ver["kit_major"] not in range(1, HUB_MAX_KIT_MAJOR + 1))
    return unknown


def pages_judged(rows):
    """{id: whether this hub may show and change it} for `rows` (whole rows of pages). False for an artifact with
    something of its own that this release does not know (pages_unknown), or with a current version that
    page_version_shown refuses: whatever it does not know, it refuses. None for one that only waits for the check of its
    signature, which nobody makes under LOCK (page_blueprint_ok): it is not shown either, but it is no artifact that
    this hub refuses for good. A few reads for all rows, each by a key, and none waits for LOCK (db_read)."""
    unknown, versions = pages_unknown(rows), {}
    for some in id_lists(row["id"] for row in rows if row["id"] not in unknown):
        # only what the answer needs: a damaged value in another column of a version is no reason to stop here, because
        # its keeper mends it with a new version (page_look)
        for ver in db_read("SELECT v.id, v.page, v.version, CASE WHEN typeof(v.kit_major)='integer' THEN v.kit_major "
                           "END AS kit_major, v.blueprint_version, v.shipped_schema_sha256, v.blueprint_sha256, "
                           "v.blueprint_sig, v.blueprint_key_id FROM pages p JOIN page_versions v ON v.page=p.id AND "
                           f"v.version=p.current_version WHERE p.id IN ({','.join('?' * len(some))})", some):
            versions[ver["page"]] = ver
    return {row["id"]: row["id"] not in unknown and page_version_shown(row, versions.get(row["id"])) for row in rows}


def pages_shown(rows):
    """Those of `rows` (whole rows of pages) that this hub may show and change, in their order (pages_judged): the one
    floor of every route and tool."""
    judged = pages_judged(rows)
    return [row for row in rows if judged[row["id"]]]


def page_shown(row):
    """pages_shown for one row of pages."""
    return bool(pages_shown([row]))


# The artifacts that pages_shown can refuse, from the records alone: each one that has something of its own of a later
# release, which are few beside all the others: an epoch, a part, a lock, another kit than the first, a share of
# another level than "open". Each arm runs on its own partial index (migrate), never as a compound UNION that SQLite may
# flatten into table scans, so every read uses SEARCH across SQLite versions.
PAGES_APART_ARMS = tuple(
    f"SELECT {one} FROM {table} WHERE {column} <> {usual} AND {column} {side} {usual}"
    for one, table, column, usual in (("id", "pages", "epoch", "0"),
                                      ("id", "pages", "layout_locked", "0"), ("id", "pages", "parts", "''"),
                                      ("page", "page_versions", "kit_major", "1"),
                                      ("page", "page_shares", "level", "'open'")) for side in "<>")


def pages_refused(agent=None, unchecked=True):
    """The ids of the artifacts that this hub refuses now (pages_judged), of one keeper or of the fleet, in their order.
    Under LOCK and in a transaction a locked layout whose signature this process did not check yet is among them, but
    not with `unchecked` False, for a caller that must not take a look that was not made for a no. A hub with no
    artifact answers at once, also when a step of its start did not add one of the columns."""
    if db_read_one("SELECT 1 FROM pages WHERE id>0 LIMIT 1") is None:
        return []
    ids = set()
    for arm in PAGES_APART_ARMS:
        ids.update(r[0] for r in db_read(arm))
    if not ids:
        return []
    rows = []
    for some in id_lists(sorted(ids)):
        marks = ",".join("?" * len(some))
        if agent is None:
            rows.extend(db_read(f"SELECT * FROM pages WHERE id IN ({marks}) ORDER BY id", some))
        else:
            rows.extend(db_read(f"SELECT * FROM pages WHERE id IN ({marks}) AND keeper=? ORDER BY id",
                                (*some, agent)))
    rows.sort(key=lambda r: r["id"])
    judged = pages_judged(rows)
    return [row["id"] for row in rows if not judged[row["id"]] and (unchecked or judged[row["id"]] is not None)]


def page_named_row(agent, ref):
    """The row of pages that `ref` of a tool's call names, a PG-<id> or a folder name of `agent`'s own (page_find),
    read with no LOCK, or None. It says nothing of what the session may do."""
    ref = ref.strip() if isinstance(ref, str) else ""
    found = PAGE_REF.fullmatch(ref.upper())
    if found:
        return db_read_one("SELECT * FROM pages WHERE id=?", (int(found.group(1)),))
    return db_read_one("SELECT * FROM pages WHERE keeper=? AND name=?", (agent, ref)) if PAGE_NAME.fullmatch(ref) \
        else None


def page_blueprints_ahead(agent, args):
    """call_tool, before the LOCK of a tool: the signature of each locked artifact that the call names (`page`, or one
    of `files`), by its PG-<id> or by its folder name, is checked now, so that the tool finds the verdict under LOCK
    (page_blueprint_ok). It answers nothing: the tool itself says what the session may do."""
    if not pages_open():
        return
    files = args.get("files")
    for ref in (args.get("page"), *(files if isinstance(files, list) else ())):
        row = page_named_row(agent, ref)
        if row and row["layout_locked"] != 0:
            pages_shown([row])


def page_looks_ahead(name, agent, args):
    """call_tool, before the LOCK of the tool `name`: ({id: the PageLook} of the artifact that a page_data or a
    read_page names, (sha256, size, the bytes or None) of the file that a read_page asks for, or None). Both read files
    of up to PAGE_FILE_MAX, and nobody does that under LOCK. The tool takes them there (page_open_check,
    page_file_read), and it says what the session may do."""
    row = page_named_row(agent, args.get("page")) if name in PAGE_LOOK_TOOLS and pages_open() else None
    if not row:
        return {}, None
    path, found = args.get("file"), None
    if name == "read_page" and isinstance(path, str) and page_path_valid(path):
        found = db_read_one(f"SELECT {page_kit_sha_sql('f.sha256')} AS sha256, f.size FROM page_files f JOIN "
                            "page_versions v ON v.id=f.version_id WHERE v.page=? AND v.version=? AND f.path=? AND "
                            "typeof(f.size)='integer'", (row["id"], row["current_version"], path))
    return {row["id"]: page_look(row)}, found and (found["sha256"], found["size"],
                                                   page_bytes(found["sha256"], found["size"]))


PAGE_LOOK_TOOLS = ("page_data", "read_page")
