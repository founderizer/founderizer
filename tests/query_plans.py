"""Which tables an SQL statement reads whole, by SQLite's own plan (EXPLAIN QUERY PLAN). A test support file: only
tests import it.

The rule: a plan line `SCAN <table or alias>` reads every row of that table, and so does `SCAN <t> USING [COVERING]
INDEX <i>` when <i> holds a row for each row of the table: a covering index saves the reads of the rows, not the walk of
every entry (a COUNT(*) is such a walk). Only an index whose CREATE INDEX has a WHERE (a partial index) can bound a
SCAN, to the rows of its WHERE, such as the open tasks, and only when that WHERE keeps the rows few however long the
fleet runs: a partial index of a part of the history that only grows (`WHERE type='session'`, `WHERE step IS NOT NULL`)
bounds nothing. So no index bounds a SCAN unless the caller names it in `bounded`, after it judged its WHERE (R24's
validation, 3 December 2026: a default of every partial index passed the read of every session record). A SEARCH reads
the rows of its key or range, and is never a scan here; a step count of the read (its growth with the history) is the
check for a key that holds much. Not counted either: a SCAN of a subquery, of a constant row or of a virtual table (its
module plans it)."""
import re

# Spaces, slice 0: the reads that must take an index of their own, {index: (statement, its values)}. SQLite takes a
# partial index only for a statement that holds the words of the index's WHERE, or a comparison that needs them: so they
# say `task_kind IS NOT NULL`, `<> ''` and `<> 0` as written, beside the condition that they are for. And `<>` alone
# walks the whole index: the range beside it makes the read a search. page_shares_page is no partial index: a share of a
# later release can name neither an agent nor a person, and the floor (pages_judged) must see it too.
SPACES_READS = {
    "pages_epoch": ("SELECT id FROM pages WHERE epoch <> 0 AND epoch < 0", ()),
    "tasks_kind_open": ("SELECT id FROM tasks WHERE task_kind IS NOT NULL AND task_kind = 'space_wake' AND state = ?",
                        ("working",)),
    "pages_locked": ("SELECT id FROM pages WHERE layout_locked <> 0 AND layout_locked > 0", ()),
    "pages_parts": ("SELECT id, epoch, parts FROM pages WHERE parts <> '' AND parts > ''", ()),
    "page_versions_kit": ("SELECT page FROM page_versions WHERE kit_major <> 1 AND kit_major > 1", ()),
    "page_shares_level": ("SELECT page FROM page_shares WHERE level <> 'open' AND level < 'open'", ()),
    "page_shares_page": ("DELETE FROM page_shares WHERE page=?", (1,)),
    "page_record_key": ("SELECT first_made, fields_made FROM page_record WHERE page=? AND list=? AND key=? "
                        "ORDER BY id DESC LIMIT 1", (1, "items", "k1")),
    "page_tombstones_slot": ("SELECT 1 FROM page_tombstones WHERE kind='slot' AND ref=?", ("S-1",)),
    "page_lanes_writer": ("SELECT slot_id FROM page_lanes WHERE writer_agent=?", ("agent-one",)),
    "page_lanes_source": ("SELECT slot_id FROM page_lanes WHERE source_grant=?", ("grant-one",)),
}

PLAN_SCAN = re.compile(r"SCAN (\w+)(?: USING (?:COVERING )?INDEX (\w+))?(?: \(.*\))?$")
NOT_ALIASES = {"WHERE", "ON", "JOIN", "LEFT", "RIGHT", "FULL", "INNER", "OUTER", "CROSS", "NATURAL", "USING",
               "GROUP", "ORDER", "LIMIT", "UNION", "EXCEPT", "INTERSECT", "SET", "VALUES", "AS", "INDEXED", "NOT",
               "WINDOW", "HAVING", "RETURNING", "DEFAULT", "SELECT", "FROM", "AND", "OR", "DO", "ESCAPE"}


class Kept:
    """A stand-in of a connection that keeps each statement that runs through it with its values (`ran`), to plan
    each one as it ran: a trace (set_trace_callback) writes the values into the text. Everything else is the
    connection's."""

    def __init__(self, db):
        self.db, self.ran = db, []

    def execute(self, sql, args=()):
        self.ran.append((sql, args))
        return self.db.execute(sql, args)

    def __getattr__(self, name):
        return getattr(self.db, name)

    def __enter__(self):
        return self.db.__enter__()

    def __exit__(self, *exc):
        return self.db.__exit__(*exc)


def plan_lines(db, sql, params=()):
    """The detail of each line of the statement's plan, with its own values (a `?` and a written value can plan
    differently: a partial index serves `state NOT IN ('done')` and not `state NOT IN (?)`)."""
    return [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + sql,
                                         params if isinstance(params, dict) else tuple(params))]


def table_names(db, sql):
    """{a name that the plan can show: its table}: each table of the database, and each alias that `sql` gives one."""
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    names = {table: table for table in tables}
    for table, alias in re.findall(r"(?:\bFROM|\bJOIN|,)\s+(\w+)\s+(?:AS\s+)?(\w+)", sql, re.I):
        if table in tables and alias.upper() not in NOT_ALIASES:
            names.setdefault(alias, table)
    return names


def scanned_tables(db, sql, params=(), bounded=()) -> set[str]:
    """The tables that the plan of `sql` reads whole (the rule of this module's docstring), by their table names.
    bounded: the partial indexes whose SCAN reads a part of their table that stays small; by default none."""
    names = table_names(db, sql)
    scanned = set()
    for line in plan_lines(db, sql, params):
        found = PLAN_SCAN.match(line)
        if found and found.group(1) in names and found.group(2) not in bounded:
            scanned.add(names[found.group(1)])
    return scanned


def planned(case, hub, call, tables, whole=()):
    """(call(), {each statement on the tables of `tables` that it ran: its values}), after the plan of each one, as it
    ran on the hub's own connection: none reads such a table whole, but a statement of `whole`, whose answer is the
    whole table. tables: the start of the tables' names, such as "page" for every table of the artifacts, so that a
    table that comes later counts too. The hub's reads outside LOCK run on that connection while it has no reader of
    its own (hub.readers_for), as in a test that opens none."""
    kept = Kept(hub.DB)
    try:
        hub.DB = kept
        answer = call()
    finally:
        hub.DB = kept.db
    names = {row[0] for row in kept.db.execute("SELECT name FROM sqlite_master WHERE type='table'")
             if row[0].startswith(tables)}
    ran = {sql: args for sql, args in kept.ran if names & set(re.findall(r"\w+", sql))}
    case.assertTrue(ran, f"no statement on the tables {tables}* ran")
    for sql, args in ran.items():
        if sql not in whole:
            assert_no_scan(case, kept.db, sql, args, tables=names)
    return answer, ran


def assert_no_sort(case, db, sql, params=()):
    """case.fail when the statement sorts its rows after it read them (USE TEMP B-TREE): its LIMIT then bounds the
    answer and not the read, which takes every row of the range."""
    plan = plan_lines(db, sql, params)
    if any("TEMP B-TREE" in line for line in plan):
        case.fail(f"sorts every row of its range: {' '.join(sql.split())}\n  " + "\n  ".join(plan))


def assert_no_scan(case, db, sql, params=(), tables=None, bounded=()):
    """case.fail with the statement and its plan when it reads one of `tables` whole (by default any table)."""
    scanned = scanned_tables(db, sql, params, bounded)
    if tables is not None:
        scanned &= set(tables)
    if scanned:
        case.fail(f"reads {', '.join(sorted(scanned))} whole: {' '.join(sql.split())}\n  "
                  + "\n  ".join(plan_lines(db, sql, params)))


def assert_index_search(case, db, sql, params, index):
    """case.fail with the statement and its plan unless it reads no table whole and searches by this index."""
    assert_no_scan(case, db, sql, params)
    lines = plan_lines(db, sql, params)
    if not any(re.match(rf"SEARCH \w+ USING (?:COVERING )?INDEX {index}\b", line) for line in lines):
        case.fail(f"does not search by {index}: {' '.join(sql.split())}\n  " + "\n  ".join(lines))
