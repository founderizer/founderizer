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


def assert_no_scan(case, db, sql, params=(), tables=None, bounded=()):
    """case.fail with the statement and its plan when it reads one of `tables` whole (by default any table)."""
    scanned = scanned_tables(db, sql, params, bounded)
    if tables is not None:
        scanned &= set(tables)
    if scanned:
        case.fail(f"reads {', '.join(sorted(scanned))} whole: {' '.join(sql.split())}\n  "
                  + "\n  ".join(plan_lines(db, sql, params)))
