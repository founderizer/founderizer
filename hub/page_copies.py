# hub/page_copies.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds what a copy of this
# fleet takes of the artifacts, and what a restore brings back of them. The copy and the restore themselves stand in
# hub/doors.py, and the artifacts in hub/integrations.py.

import hashlib, itertools, os, sqlite3


# The files of the artifacts that a copy holds, at most: the newest version of each one, with the kit that it was
# written with (backup_pages). What does not fit stays out, and the copy names it (pages_facts).
BACKUP_PAGES_BYTES = 1024 * 1024 * 1024
# What a restore holds in memory of the kits of a copy's artifacts, each different file once, until it read the records
# that say which kit each version has (kits_restored). One kit is some 100 KB, and a new one comes with a release. A
# copy is made within the same bound, counted in the same way (pages_within), so a restore keeps each kit of it.
RESTORE_KITS_BYTES = 64 * 1024 * 1024
# The live artifacts that a copy names when it leaves them out, at most; it counts the others (pages_facts). And the
# part of fleet.json that stays free for the names, each one a line of at most some 70 bytes.
BACKUP_PAGES_NAMED = 1000
BACKUP_NAMES_SPARE = 128 * 1024


def pages_notes(facts):
    """RESTORE.md's words about the artifacts, from the `pages` of fleet.json (pages_facts): (an item for "What is in
    it", only when the copy holds a file of one; a paragraph for "What is NOT in it" that names each live artifact whose
    files are not in the copy). A copy of a fleet with no artifact says nothing of them."""
    import textwrap
    if not facts:
        return "", ""
    left, said = facts["left"], []
    for why, words in (("damaged", "missing or damaged on the hub"), ("no_room", "no room in the copy"),
                       ("later", "written while this copy was made, so the next copy has them"),
                       ("unread", "the hub could not read the records of their files")):
        if facts.get(why):
            said.append(f"{pages_left_named(facts, why)} ({words})")
    if facts.get("unnamed"):
        said.append(f"and {facts['unnamed']:,} more")
    ended = f"{left:,} ended artifact{'' if left == 1 else 's'} could not go"
    out = f"**The files of some artifacts.** They are not in this copy: {'; '.join(said)}. The records hold the " \
          f"title and the rows of each. After a restore on a new machine each one stays closed until its agent " \
          f"writes a new version of it." if said else ""
    if not said and "unread" in facts:      # nor their names
        out = "**The files of the artifacts.** They are not in this copy, because the hub could not read the records " \
              "of the artifacts. After a restore on a new machine each one stays closed until its agent writes a new " \
              "version of it."
    if said and facts["files"]:
        out += " The files of every other live artifact are in this copy."
    if left and not facts["files"]:         # there is no item above to say it
        out += (" " if out else "**The files of ended artifacts.** ") + \
            f"{ended} into the copy whole: the records hold the title and the rows, and no file is here."
    return ("- `pages/`: the files of your agents' artifacts, the newest version of each one, with the kit that it was "
            "written\n  with. Older versions are not in the copy." + (
                f" {ended}\n  into it whole: the records hold the title and the rows, and no file is here."
                if left else "") + "\n" if facts["files"] else "",
            textwrap.fill(out, 110, break_on_hyphens=False) + "\n\n" if out else "")


def pages_bytes(ahead):
    """The bytes of the artifacts' files that a copy can hold, for copy_fits: those of each whole artifact of `ahead`
    (pages_ahead), its own and those of its kit, which the copy has once for each artifact; at most BACKUP_PAGES_BYTES.
    0 for a fleet with no artifact."""
    return min(BACKUP_PAGES_BYTES, sum(weight[0] for _version, files, weight in ahead[0].values() if files is not None))


# What page_lock_holds asks of an artifact, {column: its words for SQLite, `p` the row of pages and `v` the version's}:
# a value that a damaged row can hold in another form is asked for in one that SQLite and Python can read
PAGE_LOCK_SQL = {"layout_locked": "p.layout_locked<>0", "parts": "CAST(p.parts AS BLOB)",
                 "epoch": "CASE WHEN typeof(p.epoch)='integer' THEN p.epoch ELSE 0 END",
                 "kit_major": "CASE WHEN typeof(v.kit_major)='integer' THEN v.kit_major ELSE 0 END"}


def page_lock_holds(row):
    """True when the artifact `row` (PAGE_LOCK_SQL) opens only with a kit of PAGE_KITS_SHIPPED: its layout is locked,
    and this release knows the artifact. One of a newer release can have a kit that only that release ships: this hub
    refuses it and keeps it whole (pages_judged)."""
    return row["layout_locked"] != 0 and row["kit_major"] <= HUB_MAX_KIT_MAJOR and not page_newer(
        {"epoch": row["epoch"], "parts": bytes(row["parts"] or b"").decode("utf-8", "replace")})


# The artifacts of a copy with the row id of the newest version of each: the live ones first, and then the ended ones,
# the newest end first. In this order they take the room of the copy
PAGES_NEWEST = ("FROM pages p LEFT JOIN page_versions v ON v.page=p.id AND v.version=p.current_version AND "
                "typeof(p.current_version)='integer' AND p.current_version>=1")
PAGES_NAMED = "p.id, CAST(p.keeper AS BLOB) AS keeper, p.ended IS NOT NULL AS ended"
PAGES_ORDER = "p.ended IS NOT NULL, p.ended DESC, p.id"
PAGES_NOW = f"SELECT {PAGES_NAMED}, v.id AS version_id {PAGES_NEWEST} WHERE p.removed IS NULL ORDER BY {PAGES_ORDER}"
# their names alone, when SQLite cannot read the versions
PAGES_NAMES = f"SELECT {PAGES_NAMED} FROM pages p WHERE p.removed IS NULL ORDER BY {PAGES_ORDER}"
# and each of them with the files of that version. One statement, so all of it is of one moment, also with LOCK free
PAGES_COPIED = (f"SELECT p.id, v.id AS version_id, {page_kit_sha_sql('v.kit_sha256')} AS kit_sha256, "
                f"{PAGE_COUNT_SQL} AS own_files, f.version_id AS held, {PAGE_FILE_COLUMNS} {PAGES_NEWEST} "
                "LEFT JOIN page_files f ON f.version_id=v.id WHERE p.removed IS NULL ORDER BY p.id, f.path")


def pages_ahead():
    """The long work of the artifacts in a copy of the fleet, before its caller takes LOCK (ui_backup): ({artifact id:
    (its newest version's row id, its files, their weight)} (pages_copied), True), or ({}, False) when SQLite cannot
    read the records of the artifacts. Each file is read, hashed and touched in the store, so that a sweep leaves it for
    the next ATTACH_WAIT. A file that reads whole here gets its room in the copy, so a damaged artifact takes none from
    a whole one.

    The versions and their files are of one moment, and the kits are read after them (page_kits_recorded): the records
    hold the kit of a version before the version itself, so a kit that is not there is really missing. What an agent
    writes after that moment goes into the next copy, and this one says so (backup_pages). Records that SQLite cannot
    read stop no copy: it holds the records as they are, as it does for each other damage of them, and it says that the
    artifacts' files are not in it."""
    try:
        rows = db_read(PAGES_COPIED)
        kits = page_kits_recorded() if rows else {}
        return pages_copied(rows, kits, lambda sha, size: page_touch(sha, size) and
                            page_bytes(sha, size) is not None), True
    except sqlite3.Error:
        print_fault()
        return {}, False


def pages_later(ahead):
    """Under LOCK: True when the newest version of an artifact is one that `ahead` (pages_ahead) did not see, so its
    bytes are not in the size that copy_fits counts. One short read for a fleet with no artifact."""
    copied, read = ahead
    try:
        return read and any(r["id"] not in copied or copied[r["id"]][0] != r["version_id"]
                            for r in read_rows(PAGES_NOW))
    except sqlite3.Error:
        return False            # backup_pages meets it too, and says it


def pages_copied(rows, kits, there):
    """{artifact id: (the row id of its newest version, its files [(member, sha256, size, bytes or None)], their weight
    (pages_weight))} of `rows` (PAGES_COPIED); the files are None for an artifact that is not whole. there(sha256, size)
    says whether the store holds a file, asked once for each one.

    Whole is what a restore asks (pages_short) and what the artifact needs to open (page_look): each file that its
    newest version was written with (page_own_files), and its kit in `kits`, the ones that the records hold, where an
    older release that restores the copy leaves it. A locked layout whose kit no release of this hub brought is in the
    copy too, and stays closed here (page_version_kit): a newer release wrote it, and that one opens it after a
    restore."""
    served, known, copied = {}, {}, {}

    def held(*one):
        if one not in known:
            known[one] = there(*one)
        return known[one]
    for pid, some in itertools.groupby(rows, key=lambda r: r["id"]):
        some, folder, files = list(some), f"pages/PG-{pid}/", None
        version, kit = some[0]["version_id"], some[0]["kit_sha256"]
        own = page_own_files(((r["path"], r["sha256"], r["size"]) for r in some if r["held"] is not None),
                             some[0]["own_files"], held) if kits.get(kit) else None
        if own and all(page_backup_member(folder + path) for path in own):
            if kit not in served:
                served[kit] = [(rel, hashlib.sha256(data).hexdigest(), len(data), data)
                               for rel, data in sorted(kits[kit].items())]
            files = [(folder + path, *one, None) for path, one in own.items()] + \
                [(folder + rel, *one) for rel, *one in served[kit]]
        copied[pid] = version, files, pages_weight(files or [])
    return copied


def pages_weight(files):
    """What the files of one artifact (pages_copied) take of a copy: (their bytes, those of their entries in fleet.json,
    those of their members in the central directory with no Zip64, how many they are)."""
    return (sum(one[2] for one in files), sum(manifest_file_bytes(*one[:3]) for one in files),
            sum(copy_member_bytes(one[0]) for one in files), len(files))


def backup_pages(facts, config, member, zip64=False, ahead=None):
    """([(member, sha256, size, bytes or None, its row of PAGES_NOW with its weight)] of the artifacts' files that a
    copy holds, [(that row, a reason of pages_facts)] of the artifacts that it leaves out): the newest version of each
    artifact that the store holds, under pages/PG-<id>/<path>, and exactly the kit that this version was written with
    under pages/PG-<id>/kit/ (names of page_backup_member, which each client takes). The kits' bytes come with it; an
    artifact's own files are read again as the copy is packed. Under LOCK, with the records of the copy's moment, so it
    reads and touches no file: `ahead` (pages_ahead) did. A version that came after that look is not in the copy: its
    files had no look and no room. The records in the copy name it, so the copy says "later" of it.

    An artifact is in the copy whole, or not at all: one that is not whole (pages_copied), or with no room. It never
    stops the copy, because the records of the whole fleet are in the same file: one damaged artifact, or one agent with
    many large ones, would leave the fleet with no new copy. And it is never left out without a word: the copy and the
    hub's log name it (pages_facts, pages_left_said). When SQLite cannot read the records of the artifacts, the copy
    names each one whose own row it can read, or says it of all of them. The live artifacts take the room first
    (PAGES_ORDER).

    The room is what a restore takes, all of it counted before an artifact goes in (pages_within), beside the copy's
    other members: its `facts`, the records, the owner's files `config` and the central vault's `member`. A client of
    COPY_ZIP64 (zip64) unpacks more. The records of a packed copy are a member whose size is known only later, so
    backup_packed looks at that room once more."""
    copied, read = pages_ahead() if ahead is None else ahead
    pages, left = [], []
    try:
        rows = read_rows(PAGES_NOW) if read else None
    except sqlite3.Error:
        rows = None
    if rows is None:
        try:
            return [], [(r, "unread") for r in read_rows(PAGES_NAMES)]
        except sqlite3.Error:
            return [], [(None, "unread")]
    for r in rows:
        if r["id"] not in copied or copied[r["id"]][0] != r["version_id"]:
            left.append((r, "later"))
            continue
        _version, files, weight = copied[r["id"]]
        row = dict(r, weight=weight)
        if files is None:
            left.append((row, "damaged"))
        else:
            pages += [(*one, row) for one in files]
    if not pages:
        return [], left
    # the counts that are known only later, in fleet.json at their largest
    counts = {"files": BACKUP_ENTRIES_MAX, "bytes": BACKUP_OUTPUTS_BYTES, "left": 2 ** 63 - 1}
    *taken, room, large = copy_measures(
        dict(facts, outputs=counts, pages=dict(counts, artifacts=BACKUP_ENTRIES_MAX)),
        0 if "packed" in facts else q1("PRAGMA page_count")[0] * q1("PRAGMA page_size")[0], config, member, [],
        BACKUP_PAGES_BYTES, COPY_UNPACK_ZIP64 if zip64 else RESTORE_UNPACK)
    pages, over = pages_within(pages, room, taken, large, "packed" in facts)
    return pages, left + over


def pages_within(pages, room, taken=(0, 0, 0), zip64=False, packed=False):
    """(the files of `pages` (backup_pages) that a copy has room for, [(row of `pages`, "no_room")] of the others):
    whole artifacts, in their order, so the live ones come before the ended ones, inside each bound of a restore: `room`
    bytes, the kits' different files inside RESTORE_KITS_BYTES (kit_file_read), and fleet.json, the central directory
    and the members, of which the copy's other members have `taken` (copy_measures). Without the last three, some
    artifacts of many small files made each copy one that a restore refuses, and so no copy left the hub. Each artifact
    has its own weight there already (pages_weight), so this is short under LOCK. An entry of a packed copy stands one
    level deeper in fleet.json: two spaces more on each of its four lines."""
    most = (room, RESTORE_KITS_BYTES, BACKUP_MANIFEST_MAX - BACKUP_NAMES_SPARE, BACKUP_DIRECTORY_MAX,
            BACKUP_ENTRIES_MAX)
    took, kept, over, kits = [0, 0, *taken], [], [], set()
    for _pid, files in itertools.groupby(pages, key=lambda one: one[4]["id"]):
        files = list(files)
        fresh = {sha: size for _name, sha, size, data, _row in files if data is not None and sha not in kits}
        size, entries, members, count = files[0][4]["weight"]
        sums = [a + b for a, b in zip(took, (size, sum(fresh.values()), entries + 8 * packed * count,
                                             members + COPY_ZIP64_FIELD * zip64 * count, count))]
        if any(n > bound for n, bound in zip(sums, most)):
            over.append((files[0][4], "no_room"))
        else:
            kept, took, kits = kept + files, sums, kits | set(fresh)
    return kept, over


def pages_facts(pages, left):
    """What fleet.json says of the artifacts in a copy: how many it holds, their files and bytes; `left`, how many
    ended ones it leaves out; and by name each live one that it leaves out, {"PG-<id>": its keeper} under `damaged`,
    `no_room`, `later` or `unread`, each key only when there is one (backup_pages), and `unnamed`, how many more than
    BACKUP_PAGES_NAMED. `unread` is there with no name when not even the artifacts' own rows can be read. No title,
    because an artifact's words are its own. A keeper's name has at most 31 characters (AGENT_NAME), so a longer one is
    a damaged row's, and it is cut: it would fill fleet.json."""
    facts = {"artifacts": len({one[4]["id"] for one in pages}), "files": len(pages),
             "bytes": sum(one[2] for one in pages), "left": sum(bool(row and row["ended"]) for row, _why in left)}
    if any(row is None for row, _why in left):
        facts["unread"] = {}
    live = [(row, why) for row, why in left if row and not row["ended"]]
    for row, why in live[:BACKUP_PAGES_NAMED]:
        facts.setdefault(why, {})[f"PG-{row['id']}"] = bytes(row["keeper"] or b"").decode("utf-8", "replace")[:31]
    if len(live) > BACKUP_PAGES_NAMED:
        facts["unnamed"] = len(live) - BACKUP_PAGES_NAMED
    return facts


def pages_left_named(facts, why):
    """The live artifacts that a copy whose fleet.json says `facts` of its artifacts (pages_facts) leaves out for `why`,
    in the form "PG-2 of nova, PG-5 of ada", or ""."""
    return ", ".join(f"{page} of {keeper}" for page, keeper in
                     sorted(facts.get(why, {}).items(), key=lambda one: int(one[0][len("PG-"):])))


def pages_left_said(facts):
    """The hub's log names each live artifact that a copy leaves out, and counts the ended ones (pages_facts)."""
    said = [f"{words}: {pages_left_named(facts, why)}" for why, words in (
        ("damaged", "a file or the kit is missing or damaged in the hub's store"),
        ("no_room", "the copy has no room for them"), ("later", "written while the copy was made, for the next copy"),
        ("unread", "the hub cannot read the records of their files")) if facts.get(why)]
    if facts.get("unread") == {}:
        said.append("the hub cannot read the records of the artifacts")
    if facts.get("unnamed"):
        said.append(f"{facts['unnamed']} more live artifact(s), for one of these reasons")
    if facts["left"]:
        said.append(f"{facts['left']} ended artifact(s) that the store does not hold whole, or with no room")
    if said:
        print(f"WARNING: a copy of the fleet was made without the files of some artifacts. {'; '.join(said)}.",
              flush=True)


def kit_file_read(read, size, sha, files):
    """One file of an artifact's kit in a copy, by read(n), into `files` ({sha256: bytes}, each different one once, at
    most RESTORE_KITS_BYTES together): a Refusal when its bytes are not those of `size` and `sha`, which the copy's
    manifest states."""
    data = read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != sha:
        raise Refusal(422, "the bytes are not those of the manifest")
    if sha not in files and size + sum(len(one) for one in files.values()) > RESTORE_KITS_BYTES:
        raise Refusal(422, "the kits are too large")
    files[sha] = data


def pages_columns(records):
    """({table: its columns} of the artifacts' tables in a copy's `records` (a connection), the source of the newest
    version of each artifact there for a SELECT, `p` its row of pages and `v` the version's, or NULLs without one). A
    copy can be of a release of before a table or a column."""
    return ({table: {row[1] for row in records.execute(f"PRAGMA table_info({table})")}
             for table in ("pages", "page_versions", "page_files", "page_kits")},
            "pages p LEFT JOIN page_versions v ON v.page=p.id AND v.version=p.current_version AND "
            "typeof(p.current_version)='integer' AND p.current_version>=1")


def pages_restored(records, files):
    """{(sha256, size)} of the artifacts' own files that a restore keeps (pages_stored), from those of a copy's members
    (`files`: {(artifact id, path): (sha256, size)}, each checked against the copy's manifest): each only when the
    copy's `records` (a connection) name exactly it, by its path, its SHA-256 and its size, for the newest version of an
    artifact that the store holds. The manifest is the copy's own word, so a file that no record names is not kept: no
    artifact shows it, and nothing would say where it came from."""
    columns, newest = pages_columns(records)
    if not (files and columns["pages"] and columns["page_versions"] and columns["page_files"]):
        return set()
    gone = "p.removed" if "removed" in columns["pages"] else "NULL"
    named = records.execute(
        f"SELECT p.id, {PAGE_FILE_COLUMNS} FROM {newest} JOIN page_files f ON f.version_id=v.id WHERE {gone} IS NULL")
    named = {(pid, (path or b"").decode("utf-8", "replace"), (sha or b"").decode("ascii", "replace"), size)
             for pid, path, sha, size in named}
    return {one for (pid, path), one in files.items() if (pid, path, *one) in named}


def kits_restored(records, kits, files):
    """{kit_sha256: {served path: bytes}} of the kits that a restore keeps (pages_stored), from those of a copy's
    artifacts ({artifact id: {served path: sha256}}, with `files` {sha256: bytes}, each checked against the copy's
    manifest): each only when it is exactly the kit that the copy's `records` (a connection) name for the newest
    version of its artifact (page_versions.kit_sha256). The manifest is the copy's own word, and the records say what
    the version was made with, so another kit is never kept: its bytes would run in the artifact on the owner's screen.
    One of an artifact with a locked layout is kept too when no release of this hub brought it: page_version_kit gives
    it to nobody here, and the release that brought it finds it there."""
    columns, newest = pages_columns(records)
    whole = {}
    if "kit_sha256" not in columns["page_versions"]:
        return whole
    gone = "p.removed" if "removed" in columns["pages"] else "NULL"
    named = dict(records.execute(f"SELECT p.id, {page_kit_sha_sql('v.kit_sha256')} FROM {newest} WHERE {gone} IS NULL"))
    for pid, listed in sorted(kits.items()):
        kit = hashlib.sha256(page_kit_lines(listed)).hexdigest()
        if kit == named.get(pid):
            whole[kit] = {rel: files[sha] for rel, sha in listed.items()}
    return whole


def pages_stored(pages, kits, waiting):
    """The artifacts of a copy go into this hub's store: the files `pages` {(sha256, size)}, whose bytes wait in the
    folder `waiting` under their SHA-256 (page_write_stream), and the `kits` (kits_restored). Each file is read and
    checked once more on its way, and leaves `waiting` then, so the disk needs room for one file twice."""
    try:
        for sha, size in sorted(pages):
            path = os.path.join(waiting, sha)
            with open(path, "rb") as f:
                page_write_stream(f.read, size, sha)
            os.remove(path)
        for one in kits.values():
            page_kit_keep(one)
    except (OSError, Refusal) as e:     # a full disk, a damaged file that nothing can replace, or a disk that lies
        raise Refusal(503, f"Founderizer cannot keep the artifacts of this copy now: "
                           f"{getattr(e, 'strerror', None) or e}") from None


def pages_short(records):
    """(The ids of the live artifacts in a copy's `records` (a connection) whose newest version this hub does not hold
    whole once the copy's files are kept; those of the ones that it holds whole and that only a newer release opens,
    because their layout is locked and no release of this hub brought their kit.)

    Not whole: the row of that version is gone, one of its files is not in the records or not in the store
    (page_own_files), or its kit does not read as the owner's app would get it (page_version_kit, or the kit's row in
    these records). The copy left it out (pages_facts), a member of it is damaged, or the copy is of a release that put
    no artifact into one, on a machine that never had them. Both are empty for records of before the artifacts."""
    columns, newest = pages_columns(records)
    if not columns["pages"]:
        return [], []
    gone = "p.removed" if "removed" in columns["pages"] else "NULL"
    if not (columns["page_versions"] and columns["page_files"]):
        return [row[0] for row in records.execute(
            f"SELECT p.id FROM pages p WHERE p.ended IS NULL AND {gone} IS NULL")], []
    named = page_kit_sha_sql("v.kit_sha256") if "kit_sha256" in columns["page_versions"] else "''"
    known = columns["pages"] | columns["page_versions"]
    lock = ", ".join(sql if column in known else "0" for column, sql in PAGE_LOCK_SQL.items())

    def read(sql, args):
        return records.execute(sql, args).fetchall()
    short, newer = [], []
    for pid, version, count, kit, *locked in read(
            f"SELECT p.id, v.id, {PAGE_COUNT_SQL}, {named}, {lock} FROM {newest} WHERE p.ended IS NULL AND "
            f"{gone} IS NULL ORDER BY p.id", ()):
        held = kit and (page_version_kit(kit) or (columns["page_kits"] and page_kit_row(kit, read)))
        if not held or page_own_files(read(PAGE_FILES_SQL, (version,)), count,
                                      lambda *one: page_bytes(*one) is not None) is None:
            short.append(pid)
        elif kit not in PAGE_KITS_SHIPPED and page_lock_holds(dict(zip(PAGE_LOCK_SQL, locked))):
            newer.append(pid)
    return short, newer
