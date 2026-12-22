# hub/scrub.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds seatbelt; the search
# of logins by tags (R14) and its caches; scrub.

import builtins, codecs, collections, contextlib, diagnostics, dis, functools, hashlib, hidden, inspect, json, math, os
import re, subprocess, sys, threading, time, unicodedata


# ---------------------------------------------------------------- seatbelt

SECRET_RUN = re.compile(r"\S+")
JSON_ESCAPE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|(["\\/bf]))')      # the escapes of a JSON string that can be in a login
JSON_SIMPLE_ESCAPE = {"b": "\b", "f": "\f"}
JSON_ESCAPE_TAIL = re.compile(
    r'\\(?:u[0-9a-fA-F]{0,3}|u[dD][89abAB][0-9a-fA-F]{2}(?:\\(?:u[0-9a-fA-F]{0,3})?)?)?\Z')


def json_plain(text):
    """The text with the JSON string escapes undone in one pass from the left: \\", \\\\, \\/, \\b, \\f and \\uXXXX (a
    pair of them for one character too). One pass: \\\\u00e9 is a backslash and the text u00e9, not a letter."""
    plain = JSON_ESCAPE.sub(
        lambda m: chr(int(m.group(1), 16)) if m.group(1) else JSON_SIMPLE_ESCAPE.get(m.group(2), m.group(2)), text)
    return plain.encode("utf-16", "surrogatepass").decode("utf-16", "replace")      # a pair becomes its one character


SCRUB = threading.local()       # the registered logins that this thread's scrub() read once for its whole value


def secret_key():
    """The registered logins as a hashable key: (salt, hash, length) per row. The hub keeps only salted hashes.

    read_rows and not q: guard and mask_secrets reach here, and both now run on the start-text path, which
    admit_task calls inside the transaction that writes a task, its first attempt and its start event together or
    not at all. q commits at once, so a q here committed the half-written task. A read needs no commit.

    While this thread runs scrub(), it gives the logins that scrub read once for its whole value (SCRUB).

    It keeps each row's tag (R14) in SCAN["tags"] for the search (scan_parts): a row's tag is of its value, so it is
    never wrong for that row, and the map is made again, of the rows of now, when it holds twice as many."""
    held = getattr(SCRUB, "key", None)
    if held is not None:
        return held
    rows = read_rows("SELECT salt, hash, len, tag FROM secrets ORDER BY id")
    key = tuple((r["salt"], r["hash"], r["len"]) for r in rows)
    tags = SCAN["tags"]
    if len(tags) > 2 * len(key) + 64:
        tags = {}
    fresh = {row: r["tag"] for row, r in zip(key, rows)
             if r["tag"] and tags.get(row) != r["tag"] and SCAN_TAG.fullmatch(r["tag"])}
    if fresh or tags is not SCAN["tags"]:
        SCAN["tags"] = {**tags, **fresh}        # a new map: a search that reads the old one meanwhile reads it whole
    return key


# No login that the hub finds is shorter: fingerprint_items and POST /secrets take a length of 8 or more, a row
# without a length matches letter-and-digit tokens of 8 or more, and a JSON escape only makes a login longer.
LOGIN_LEAST = 8
# A name that the hub makes of someone's words drops their final dots: the end of a duty's first sentence (duty_name)
# and of a profile's "Responsible for" line (looks_after_text). A login that ends in dots there is shown and kept
# without them, in the name and in every copy of it, and a search for the whole login never finds that. So the search
# also finds a login whose last DROPPED_DOTS dots or fewer are gone, where the rest has LOGIN_LEAST characters or more
# and lies in a run that a name can make, of DOTS_RUN_MOST characters at most (find_secret_spans); and a name drops the
# dots of a run of LOGIN_LEAST or more characters only when the run ends in DROPPED_DOTS or fewer (final_dots_off).
# A shorter rest is not looked for: it is an ordinary word as often as a login (a login "admin..." would have masked
# every "admin," in the state), and a cut keeps only a run of LOGIN_LEAST or more whole (cut_whole). So a login of 8 to
# 10 characters whose rest without its final dots is shorter than 8 is not found where a name dropped those dots.
DROPPED_DOTS = 3
DOTS_RUN_MOST = 256             # a name is at most LOOKS_AFTER_MAX characters, and a line glues a few to it
DOTS_TAIL = 8                   # and those few close it: a ")", a ":", a "," or a "." before a space (rest_ends)
# The search finds nothing in a text shorter than SECRET_TEXT_LEAST, as it always did, and json_plain makes no text
# longer, so secret_hit does not look such a text up.
SECRET_TEXT_LEAST = LOGIN_LEAST


def machine_memory():
    """The bytes of memory of the machine that the hub runs on, or None where Python cannot read them (Windows, or a
    sysconf that answers -1). In a container these are the host's, not the container's limit."""
    try:
        page, pages = os.sysconf("SC_PAGE_SIZE"), os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return None
    return page * pages if page > 0 and pages > 0 else None


def spans_bytes(memory):
    """The bound of scrub()'s cache of the search, for a machine of `memory` bytes (None: not known): 128 MB, and a
    sixteenth of the memory where that is less."""
    return min(128 * 1024 * 1024, (memory if memory and memory > 0 else 2 ** 40) // 16)


# Two caches of the search:
# - the general one, as it always was: 8,192 texts of any length. The guard of each tool call, the masks of each tool
#   result, an attachment and a knowledge file use it, and so does a text of the state that is too long for the other;
# - scrub()'s own, for the texts of up to SCRUB_TEXT_MOST characters that it asks for (spans_of). It asks for all the
#   texts of the state that the Mac app reads every 3 seconds, in the same order at each read, so its cache must hold
#   all of them: a cache that holds fewer keeps none that the next read asks for, and each read searches every text
#   again. With 8,192, a copy of the first fleet's database with 2.3 times its rows (some 10,400 different texts) took
#   454 to 705 ms for each read in place of 73 to 76 ms, and calls that came in during a read waited up to 177 ms
#   (11 November 2026). The live state had 3,751 different texts, and it grows each day. On 17 November 2026 it had
#   10,052, some 1,050 more each day, because it carries every ended task: at 65,536 the state would outgrow the cache
#   in about seven weeks, and then each read of the state would take some 18 s of the hub's processor (a review's
#   measurement with a smaller cache), every 3 seconds. The bounds below hold about six months of that growth; a
#   state of the open work only is what ends it. Every other scrub (task events, messages, conversations, an agent's
#   read of its messages) fills the cache too, so a hub that runs for weeks fills it to its bounds whatever the size of
#   the state: the texts that the next read of the state asks for stay, as the last asked. An entry keeps its text,
#   and the text's bytes (sys.getsizeof) and SPAN_ENTRY_BYTES of its own count against SCRUB_SPANS_BYTES: the 9,849
#   texts that the live state put in it held 5.3 MB, 537 bytes a text, and their entries 142 bytes more each. The
#   bound is 128 MB, and a sixteenth of the machine's memory where that is less: the app takes a new hub's server of
#   2 GB since W3 (ServerCheck.hubMemory), and hubs of 1 GB remain: there it is some 60 MB. So the cache holds some
#   195,000 texts of the state's mean size (about six months of the growth above), some 180,000 on a hub of 2 GB (a
#   plan of 2 GB gives its system some 1,900 MB), some 90,000 on a hub of 1 GB, and fewer longer ones, where 262,144
#   texts of 4,000 characters with one emoji in each would have been about 4 GB.
SECRET_SPANS_KEPT = 8192
SCRUB_SPANS_KEPT = 262144
SCRUB_SPANS_BYTES = spans_bytes(machine_memory())
SPAN_ENTRY_BYTES = 150
SCRUB_TEXT_MOST = 4096


JSON_BREAK = re.compile(r"\\[nrt]")    # a line break or a tab, as a JSON string writes it: in the run, not between


def rest_ends(run):
    """Where in a run the rest of a login can end that a name dropped its final dots from: at the run's end, or before
    the last characters of the run when none of them is a letter or a digit, DOTS_TAIL of them at most. Every place
    that sets a name in a line puts at most a ")", a ":", a "," or a "." after it, and then a space, a line break or
    nothing; a rest that a letter or a digit follows in its run is part of another word. A JSON text writes a line
    break or a tab as two characters of the run (JSON_BREAK), which json_plain leaves as they are: each of them ends
    a line there, as the run's end does."""
    ends = {}
    for stop in [m.start() for m in JSON_BREAK.finditer(run)] + [len(run)]:
        end = stop
        ends[end] = None
        while end > 0 and stop - end < DOTS_TAIL and not run[end - 1].isalnum():
            end -= 1
            ends[end] = None
    return list(ends)


@functools.lru_cache(maxsize=64)
def long_runs(least):
    """The runs of `least` or more characters, found whole in one search of the text (SECRET_RUN)."""
    return re.compile(r"(?<!\S)\S{%d,}" % least)


def run_least(n):
    """The shortest run that the search reads for a row: one that can hold its login of n characters, or the rest of
    it without its final dots (LOGIN_LEAST or more). A row without a length matches tokens of LOGIN_LEAST or more."""
    return min(n, max(n - DROPPED_DOTS, LOGIN_LEAST)) if n else LOGIN_LEAST


def find_secret_spans(text, key):
    """Every (start, end) of a registered login in text. A login may contain punctuation and may be glued
    to other characters; it cannot contain whitespace. Rows without a length match whole letter-and-digit
    tokens, as before.

    A login whose last DROPPED_DOTS dots or fewer were dropped (a name made of the words that held it: duty_name,
    looks_after_text) is found too, where the rest of it has LOGIN_LEAST characters or more, lies in a run of
    DOTS_RUN_MOST characters at most, and ends where a name's end can be in its run (rest_ends). Its span is that
    rest. So a text full of punctuation, paths or links costs at most a few more hashes for each run of it.

    Only the runs that can hold a login are read (run_least), which one search of the text finds. In a copy of the
    first fleet's state, 2,922 of 178,399 runs were long enough for logins of 30 characters or more, the shortest of
    the live fleet (11 November 2026). A window is hashed with "surrogatepass": a lone surrogate, which a JSON field
    can bring, is in no login, and the search used to stop with an exception on it. Each row's own spans:
    secret_spans_each."""
    return tuple(sorted(span for spans in secret_spans_each(text, key).values() for span in spans))


def secret_spans_each(text, key):
    """find_secret_spans of a text for each row of key: {row: its spans} for each row that the text holds. A row that
    key holds twice (register_fingerprints writes a row again before it deletes the old one) is searched once. What a
    row finds does not depend on the other rows: one search finds the runs long enough for the shortest row
    (run_least), and a row reads only the runs long enough for itself. So a cache of the search (SpanCache) searches a
    text again for the rows that it has not searched it for, and for no other.

    A text whose search hashes SEARCH_CHILD_WORK windows or more (search_work) is searched in a child process, and
    every other text here (secret_spans_here). The search hashes each window of each run for each login, in pure
    Python, and it holds Python's interpreter lock while it runs: on 20 November 2026 the 5.7 MB of one delivery's
    files took about 4 minutes, and every call of the hub ran about 100 times slower meanwhile (16 to 29 s for each MB
    with 166 logins). A thread that waits for a child holds no interpreter lock. A text that a delivery's search ahead
    has searched already (searched_ahead) gives that answer.

    Since R14 that is the search of the rows that no tag finds: a row that its tag finds (scan_parts) is searched here,
    in one pass for all of them whatever the length of the text (scan_spans). A row whose tag's checks found nothing
    SCAN_MISSES_MOST times in this text (its last characters are public words, as an Azure connection string's
    ".windows.net" or a Postgres URL's "mode=require", or someone copied them) is searched by its hash too, here or in a
    child as the rows with no tag are: until round 2 of R14's review the whole text counted as holding it, and an honest
    log with 257 lines of "sslmode=require" was masked whole. Its hashes count (scan_hashes). Past the bound of a
    file's search (scan_bound) the text is not searched for it, and the file is too costly (TooCostly), as one whose
    search costs more, unless the search found a login there (that one's checks before they stopped, or another row):
    until round 4 of that review the text counted as holding it, and the owner's own large export, which is taken past
    its bounds (owner_file_checked), was refused as one that holds a registered login."""
    fast, key = scan_parts(key)
    found, over = scan_spans(text, fast) if fast else ({}, ())
    ahead = getattr(AHEAD, "found", None)
    if ahead is not None and (text, key) in ahead:
        found.update(ahead.pop((text, key)))
        key = ()
    costly = False
    if over:
        work, most = rows_work(text, over), getattr(SCAN_WORK, "most", None)
        costly = most is not None and scan_hashes() + work > most
        if not costly:
            SCAN_WORK.hashes = scan_hashes() + work
            key += over
    if key:
        # (characters times logins first: no more work than that, and most texts are short enough to need no count)
        if len(text) >= SECRET_TEXT_LEAST and len(text) * len(set(key)) >= SEARCH_CHILD_WORK and \
                rows_work(text, key) >= SEARCH_CHILD_WORK:
            found.update(searched_once([(text, key)])[0])
        else:
            found.update(secret_spans_here(text, key))
    if costly and not found:
        raise TooCostly(422, CHAT_FILE_TOO_MUCH)
    return found


def secret_spans_here(text, key):
    """secret_spans_each in this process: the search itself, which login_search_child runs in a child as well."""
    found = {}
    if len(text) < SECRET_TEXT_LEAST or not key:
        return found
    runs = [(m.start(), m.group(0)) for m in long_runs(max(1, min(run_least(n) for _, _, n in key))).finditer(text)]
    ends = {}
    for row in dict.fromkeys(key):
        salt, digest, n = row
        spans = []
        base = hashlib.sha256(salt.encode())
        for start, run in runs:
            if not n:
                for m in re.finditer(r"[A-Za-z0-9]{8,}", run):
                    h = base.copy()
                    h.update(m.group(0).encode())
                    if h.hexdigest() == digest:
                        spans.append((start + m.start(), start + m.end()))
                continue
            for i in range(len(run) - n + 1):
                h = base.copy()
                h.update(run[i:i + n].encode("utf-8", "surrogatepass"))
                if h.hexdigest() == digest:
                    spans.append((start + i, start + i + n))
            if n <= LOGIN_LEAST or not max(n - DROPPED_DOTS, LOGIN_LEAST) <= len(run) <= DOTS_RUN_MOST:
                continue                    # no rest that the search looks for, or no run that a name can make
            if start not in ends:           # where the rest of a login can end: each row reads the same places
                ends[start] = rest_ends(run)
            for end in ends[start]:
                for dots in range(1, DROPPED_DOTS + 1):
                    size = n - dots
                    if not LOGIN_LEAST <= size <= end or run.startswith("." * dots, end):
                        continue            # no rest that long there, or the whole login is: the loop above reads it
                    h = base.copy()
                    h.update(run[end - size:end].encode("utf-8", "surrogatepass"))
                    h.update(b"." * dots)
                    if h.hexdigest() == digest:
                        spans.append((start + end - size, start + end))
        if spans:
            found[row] = spans
    return found


# ---------------------------------------------------------------- the search by tags (R14)
#
# The search above hashes each window of each run for each login, because the hub keeps only a salted hash of each:
# its time grows with the text times the logins (4 minutes for the 5.7 MB of one delivery with 166 logins, 20
# November 2026). A login whose row has a tag (vault.scan_tag: the marks of the 5 places that start the 12 characters
# before the final dots of its value, under the scan key, which the central vault makes from the value that it holds)
# is found in one pass over the text instead: the marks of every place of the text (vault.scan_marks, in C: a table,
# shifts and XORs of one large integer, one character for every other place), one search of a regex for the places
# whose two characters, 32 bits, are 4 marks of a login's (one place in some 4 billion for each login, so about once in
# 10 MiB with 500 logins), and the hashes of that login only there (scan_check). What a login finds is what the search
# above finds for it: the whole login in a run, and the rest of one whose last dots a name dropped (each holds the 12
# characters before the final dots, at the same distance from its start). The hub holds the scan key in memory only,
# from the central vault (hub_key secret_scan, scan_turn): a copy of the records, with their tags, opens nothing. A row
# with no tag of this key and of this version of the tags (one that the hub registered before R14 or before the key
# came, a login that no vault of the hub's holds, a value that scan_tag gives none, a row with no length) is searched as
# before, so nothing is found less; the time of that search grows with those rows alone.
#
# A text that holds copies of a login's window (public words end many values: "?sslmode=require", ".windows.net") makes
# the hub check that login at each copy: one hash each, and the rest of a value with final dots. A row that
# SCAN_MISSES_MOST checks in one text found nothing for is checked no more there by its tag: it is searched by its hash
# in that text, as a row with no tag (secret_spans_each), and past a file's bound that file is too costly (scan_bound).
# A row that SCAN_CHECKS_MOST checks found in all is checked no more either: the text holds it again and again, and
# counts as holding it, its whole text one span. The search goes on for the other rows. Each check is counted
# (scan_hashes) against the bounds of a file's search (InboundSearch), one that makes no hash as one that does, and
# SCAN_STRAYS_PER_HASH places that the regex finds and no login's pair holds as one more.
#
# key and kid: this process's scan key and its id; tables: the table of each key that it held, by the key's id, so
# that a search reads its rows' tags with their own key while the key changes; tags: {row: tag}, as secret_key read them
# last; asked_for, passed_for, asked: the central vault's thread's (scan_turn)
SCAN = {"key": None, "kid": None, "tables": {}, "tags": {}, "asked_for": None, "passed_for": None, "asked": set()}
SCAN_BATCHES = 4                # scan_tags requests of one pass of scan_turn: one pass for each status read
SCAN_INDEXES = collections.OrderedDict()   # ((row, tag), ...) -> scan_index of them, the last asked last
SCAN_INDEXES_KEPT = 16
SCAN_INDEXES_LOCK = threading.Lock()       # for SCAN_INDEXES only, never for a search
SCAN_SPACE = re.compile(r"\s")             # what ends a run (SECRET_RUN): no login holds it
SCAN_LAST_SPACE = re.compile(r"(?s).*\s")  # the last of them before a place: where its run starts
SCAN_CHUNK = 256 * 1024         # the places of a text whose marks one step makes: memory of some 6 times this
SCAN_TAG = re.compile(re.escape(SCAN_VERSION) + r":[0-9a-f]{16}:[0-9a-f]{%d}:[0-%d]" % (2 * SCAN_MARKS, SCAN_DOTS))
SCAN_MISSES_MOST = 256          # checks of one row in one text that find nothing: the chance of one is 1 in 2^32
SCAN_CHECKS_MOST = 65536        # checks of one row in one text in all: a text that holds its login again and again
SCAN_STRAYS_PER_HASH = 8        # places of the regex that no pair holds, for the cost of one hash: a key's text of
#                                 such places, every other one, took 773 ms for 10 MiB, 15 times a random text's
SCAN_RUNS_KEPT = 4096           # the runs of one text that scan_run keeps, of the values with final dots
SCAN_WORK = threading.local()   # hashes: what this thread's searches by tags hashed (scan_hashes); most: scan_bound's


def scan_key_set(key):
    """The scan key of this process (the central vault's: scan_turn), and its table; None: none, so every login is
    searched by its hashes."""
    if key is None:
        SCAN.update(key=None, kid=None)
        return
    kid = scan_key_id(key)
    SCAN["tables"][kid] = scan_table(key)       # before the id, which a search reads first
    SCAN.update(key=bytes(key), kid=kid)


def scan_tag_here(value):
    """The tag of a value that the hub holds itself (a chat app's token, a Google or MCP token, the practice site's
    key), under this process's scan key, or None without one, for a value with none (vault.scan_tag), and in a process
    whose tags do not give their known answer (vault.SCAN_SOUND): its row is then searched by its hash."""
    key = SCAN["key"]
    return scan_tag(key, value) if key is not None and SCAN_SOUND else None


def scan_parts(key):
    """(the rows of key that their tags find, as (row, its tag), and the rows that their hashes find), each in key's
    order: a row with a length and a tag of this version and this process's scan key (SCAN["tags"], which secret_key
    reads) is found by its tag (scan_spans). In a process whose functions of the tags do not give the known answer of
    their version (vault.SCAN_SOUND: an edit that changed them and kept the version), no tag is trusted: a tag kept
    from before would find nothing, for good."""
    kid, tags = SCAN["kid"], SCAN["tags"]
    if kid is None or not tags or not SCAN_SOUND:
        return (), tuple(key)
    mine, fast, slow = f"{SCAN_VERSION}:{kid}:", [], []
    for row in key:
        tag = tags.get(row)
        if tag is not None and tag.startswith(mine) and row[2] and row[2] - int(tag[-1]) >= SCAN_TAGGED_LEAST:
            fast.append((row, tag))
        else:
            slow.append(row)
    return tuple(fast), tuple(slow)


def scan_index(rows):
    """(regex, pairs) of rows that their tags find, (row, its tag) each: pairs, {two characters of the marks
    (vault.scan_marks): ((row, lead, final dots), ...)}, the marks of the places of a login's window, read from its
    first place or from its second, where lead is how far that place lies from the login's start; regex, the places of
    the marks where one of them may start: a first character of a pair followed by a second one. Kept for the last
    SCAN_INDEXES_KEPT sets of rows (a new login makes a new set)."""
    with SCAN_INDEXES_LOCK:
        got = SCAN_INDEXES.get(rows)
        if got is not None:
            SCAN_INDEXES.move_to_end(rows)
            return got
    pairs = {}
    for row, tag in dict.fromkeys(rows):
        _, _, marks, dots = tag.split(":")
        marks, dots = bytes.fromhex(marks), int(dots)
        lead = row[2] - dots - SCAN_WINDOW
        for at in (0, 1):
            pair = chr(marks[at] | marks[at + 1] << 8) + chr(marks[at + 2] | marks[at + 3] << 8)
            pairs[pair] = pairs.get(pair, ()) + ((row, lead + at, dots),)
    got = (re.compile("[%s](?=[%s])" % (scan_class(pair[0] for pair in pairs), scan_class(pair[1] for pair in pairs))),
           pairs)
    with SCAN_INDEXES_LOCK:
        SCAN_INDEXES[rows] = got
        while len(SCAN_INDEXES) > SCAN_INDEXES_KEPT:
            SCAN_INDEXES.popitem(last=False)
    return got


def scan_class(marks):
    """The inside of a regex's class of these marks."""
    return "".join(re.escape(mark) for mark in sorted(set(marks)))


def scan_hashes():
    """How many hashes this thread's searches by tags made (scan_check): the work that a file's search counts."""
    return getattr(SCAN_WORK, "hashes", 0)


@contextlib.contextmanager
def scan_bound(most):
    """Inside it, this thread's search hashes `most` more at most for the rows that it searches by their hashes after
    their tags' checks (secret_spans_each): a text that would cost more makes the file too costly (TooCostly), as a
    file's search past its other bounds does (InboundSearch, chat_file_check)."""
    SCAN_WORK.most = scan_hashes() + most
    try:
        yield
    finally:
        SCAN_WORK.most = None


def scan_spans(text, rows):
    """(found, over) of the rows that their tags find ((row, its tag) each: scan_parts), in one pass over the text
    whatever their number: the marks of the text, SCAN_CHUNK places at a time, the places where the index of the rows
    finds 4 marks of a login's window, and there the hashes of that login only, of the whole login and of its rests
    (scan_check). found: the same spans as secret_spans_here, each row's in their order, but for a row that
    SCAN_CHECKS_MOST checks found: the text counts as holding it, its whole text one span. over: the rows, in their
    order, that SCAN_MISSES_MOST checks found nothing for, which the caller searches by their hashes
    (secret_spans_each), with the spans that their checks found before in found. The search goes on without either. The
    marks are those of the key of the rows' tags (all of one key: scan_parts), which this process keeps."""
    found, size, asked = {}, len(text), rows
    if size < SCAN_TAGGED_LEAST or not rows:
        return found, ()
    regex, pairs = scan_index(rows)
    table = SCAN["tables"][rows[0][1][len(SCAN_VERSION) + 1:][:16]]
    runs, gone, over, checks, misses = {}, set(), set(), collections.Counter(), collections.Counter()
    hashed = strays = 0
    places = size - SCAN_WINDOW + 2     # the places whose two characters of marks read whole characters
    step = max(2, SCAN_CHUNK & ~1)      # even: a window that starts at a chunk's last place is read at the next one's
    for at in range(0, places, step):
        # the marks of this chunk's places and of those after it that its last pair reads: the regex reads them all (a
        # limit of its search would hide that pair's second character), and the places past the chunk end it
        limit = (min(step, places - at) + 1) // 2
        marks, start = scan_marks(scan_low(text[at:at + step + SCAN_WINDOW]), table), 0
        while start is not None:
            for m in regex.finditer(marks, start):
                start, i = None, m.start()
                if i >= limit:
                    break
                ones = pairs.get(marks[i:i + 2])
                if ones is None:
                    strays += 1             # a mark of each class, and no login's pair: counted, at a hash's part
                    continue
                for row, lead, dots in ones:
                    place = at + 2 * i - lead
                    if place < 0 or row in gone:
                        continue
                    # a check is counted, and a miss, also where no hash can be made (white space before the window)
                    spans, made = scan_check(text, place, row, dots, runs)
                    hashed += made or 1
                    checks[row] += 1
                    if spans:
                        found.setdefault(row, []).extend(spans)
                    else:
                        misses[row] += 1
                    if misses[row] > SCAN_MISSES_MOST or checks[row] > SCAN_CHECKS_MOST:
                        gone.add(row)
                        if misses[row] > SCAN_MISSES_MOST:
                            over.add(row)
                        start = i + 1
                if start is not None:       # a row that is checked no more: the rest without it
                    rows = tuple(one for one in rows if one[0] not in gone)
                    if not rows:
                        start = None
                        places = 0
                    else:
                        regex, pairs = scan_index(rows)
                    break
            else:
                start = None
        if not places:
            break
    SCAN_WORK.hashes = scan_hashes() + hashed + strays // SCAN_STRAYS_PER_HASH
    # a row of over keeps what its checks found: its search by its hash finds each of them again, in its place, and
    # past a file's bound they still make that file a hit (secret_spans_each)
    for row in gone - over:
        found[row] = [(0, size)]
    for spans in found.values():
        spans.sort()
    return found, tuple(row for row, _ in dict.fromkeys(asked) if row in over)


def scan_check(text, at, row, dots, runs):
    """(the spans of one login that start at this place of the text, the hashes that made them), as secret_spans_here
    finds them: the login whole in a run, and for a value with final dots (dots: how many, up to DROPPED_DOTS) the rest of
    it without the last of them that a name dropped (in a run that a name can make, ending where rest_ends says), each
    by its salted hash. runs: this search's runs that a name can make, by their start (scan_run)."""
    salt, digest, n = row
    spans, made, base = [], 0, hashlib.sha256(salt.encode())
    if at + n <= len(text) and not SCAN_SPACE.search(text, at, at + n):
        h = base.copy()
        h.update(text[at:at + n].encode("utf-8", "surrogatepass"))
        made += 1
        if h.hexdigest() == digest:
            spans.append((at, at + n))
    run = scan_run(text, at, n, runs) if dots else None
    if run is None:
        return spans, made
    start, part, ends = run
    for dropped in range(1, dots + 1):
        size = n - dropped
        end = at - start + size
        if end > len(part) or end not in ends or part.startswith("." * dropped, end):
            continue
        h = base.copy()
        h.update(part[end - size:end].encode("utf-8", "surrogatepass"))
        h.update(b"." * dropped)
        made += 1
        if h.hexdigest() == digest:
            spans.append((start + end - size, start + end))
    return spans, made


def scan_run(text, at, n, runs):
    """(its start, the run, the places of rest_ends in it) of the run of the text that the place `at` is in, when a
    rest of a login of n characters can lie in it: a run that a name can make, of max(n - DROPPED_DOTS, LOGIN_LEAST) to
    DOTS_RUN_MOST characters, as secret_spans_here reads. Its length is told by two searches of DOTS_RUN_MOST characters
    at most, before the run is cut out or rest_ends reads it; runs keeps, by their start, the ends of SCAN_RUNS_KEPT
    runs of this text and the rest_ends of those that a rest can lie in."""
    low = max(0, at - DOTS_RUN_MOST)
    m = SCAN_LAST_SPACE.match(text, low, at)
    start = m.end() if m else 0 if low == 0 else None
    if start is None:
        return None             # no white space in the DOTS_RUN_MOST characters before: a longer run
    got = runs.get(start)
    if got is None:
        if len(runs) >= SCAN_RUNS_KEPT:
            runs.clear()
        m = SCAN_SPACE.search(text, start, start + DOTS_RUN_MOST + 1)
        got = runs[start] = [m.start() if m else len(text) if start + DOTS_RUN_MOST >= len(text) else None, None]
    stop = got[0]
    if stop is None or not max(n - DROPPED_DOTS, LOGIN_LEAST) <= stop - start <= DOTS_RUN_MOST:
        return None
    if got[1] is None:
        part = text[start:stop]
        got[1] = (part, set(rest_ends(part)))
    return (start,) + got[1]


SEARCH_CHILD_WORK = 100000      # windows that the search hashes: some 0.03 s here, 0.05 s with a child's start
SEARCH_LONG_WORK = 3000000      # and about 1 s here: a search that waits for a place, or counts as a login undone
# A child's time follows its own work, the windows that it hashes (rows_work) of the rows that their hashes find (R14):
# the rows with no tag of this key, and those whose tags' checks missed too often in that text (secret_spans_each).
# Until R14 each child had up to two hours, for one run of 24 MiB, the most of a delivery, at 186 us for each character
# with 166 logins (20 November 2026): 1.1 us a window, here doubled. SEARCH_CHILD_LEAST at least, for a hub whose
# processors are busy. And SEARCH_CHILD_MOST at most: a child holds one of SEARCH_CHILDREN's places, and its asker the
# text, meanwhile, so 500 rows with no tag and one large text would hold them for hours (a review of R14, 1 December
# 2026). Some 33 minutes, not two (round 2 of that review) nor 15 (round 4): until the owner's Mac moves the central
# vault to tags (VAULT.md), every row is searched by its hash, and so is each value too short for a tag; an honest file
# of OUTPUTS_FILE_MAX in long runs (a minified JSON or CSV) with the 166 logins of 20 November takes some 26 minutes at
# 1.1 us a window, and with 200 some 31, where the two hours before R14 searched it. Since R15 a delivered file's search
# gives each long form of a window of its bytes a child of its own (LoginSearch), far shorter. A long text that a child
# did not search in its time counts as holding each of its logins (searched_by_child), so nothing passes that the search
# did not read.
SEARCH_WINDOW_SECONDS = 2.2e-6
SEARCH_CHILD_START = 15         # and a child's start, its reads and its answer
SEARCH_CHILD_LEAST = 120
SEARCH_CHILD_MOST = 2000
LOGIN_SEARCH_VALUES = ("SECRET_TEXT_LEAST", "LOGIN_LEAST", "DROPPED_DOTS", "DOTS_RUN_MOST", "DOTS_TAIL", "JSON_BREAK")
LOGIN_SEARCH_PARTS = ("rest_ends", "long_runs", "run_least", "secret_spans_here")    # the search, as the child runs it
LOGIN_SEARCH_MAIN = """
def watch(fd):
    while os.read(fd, 1):       # the hub writes nothing: the read ends when no hub holds the pipe's other end
        pass
    os._exit(3)


def main():
    head = json.loads(sys.stdin.buffer.readline())
    signal.alarm(head["seconds"])       # and no search outlives the wait of the hub that asked for it
    threading.Thread(target=watch, args=(head["life"],), daemon=True).start()
    try:
        os.nice(head["nice"])   # the hub's own threads come first, unless the asker holds the hub's lock
    except (AttributeError, OSError):
        pass
    rows = [tuple(row) for row in head["rows"]]
    answers = []
    for size, places in head["texts"]:
        text = sys.stdin.buffer.read(size).decode("utf-8", "surrogatepass")
        key = tuple(rows[place] for place in places)
        found = secret_spans_here(text, key)
        answers.append([[places[key.index(row)], spans] for row, spans in found.items()])
    sys.stdout.write(json.dumps(answers))


main()
"""
# The read end of a pipe whose write end only this process holds (os.pipe makes both ends non-inheritable). Each child
# of the search gets the read end, and its read ends when this process ends or starts its new code (exec_again keeps
# its children, and systemd's KillMode=process stops only the hub), so no child searches on for a hub that is gone.
LOGIN_SEARCH_LIFE = os.pipe()
# login_search_child's answer when no child finished the search: one passed its time (child_seconds), or two failed
SEARCH_UNDONE = object()
# The children of long searches (SEARCH_LONG_WORK) at one time, of the threads that hold no LOCK: at most one for
# each processor. Each searches for up to its time (child_seconds), and its asker holds the text and its bytes
# meanwhile; a shorter search takes no place, so that it never waits hours behind a delivery's.
SEARCH_CHILDREN = threading.BoundedSemaphore(max(1, os.cpu_count() or 1))
AHEAD = threading.local()       # found: {(text, rows): spans}, this thread's answers of a search ahead (searched_ahead)
SEARCHING = {}                  # the digests and rows of a search's texts: [done, answer] of a search that runs now
SEARCHING_LOCK = threading.Lock()


def search_work(text, key):
    """At most how many windows secret_spans_here hashes for this text: the characters of its runs that are long enough
    for the shortest row, for each row. Characters alone do not tell it: a text of 32,767 characters that is one run
    (base64, a JSON on one line) took 2.0 s here with 166 logins, and one of words with spaces almost nothing. A row
    that its tag finds (scan_parts) hashes no window there: it counts nothing."""
    return rows_work(text, scan_parts(key)[1])


def rows_work(text, key):
    """search_work of these rows, each as secret_spans_here searches it, whatever its tag."""
    rows = set(key)
    if not rows:
        return 0
    least = max(1, min(run_least(n) for _, _, n in rows))
    return sum(m.end() - m.start() for m in long_runs(least).finditer(text)) * len(rows)


def login_search_program():
    """The program of a child that searches texts (login_search_child): the values of the search
    (LOGIN_SEARCH_VALUES) and its functions (LOGIN_SEARCH_PARTS), as this process runs them, made once at the import
    of the hub. Their text comes from the hub's files, which a release changes before the hub starts again: so the
    functions of the program must do what this process's own functions do (code_text), or there is no program, and
    every search runs here."""
    lines = ["import functools, hashlib, json, os, re, signal, sys, threading"]
    for name in LOGIN_SEARCH_VALUES:
        value = globals()[name]
        lines.append(f"{name} = re.compile({value.pattern!r}, {int(value.flags)})" if isinstance(value, re.Pattern)
                     else f"{name} = {value!r}")
    lines += [inspect.getsource(globals()[name]) for name in LOGIN_SEARCH_PARTS]
    program = "\n".join(lines)
    try:
        made = {}
        exec(compile(program, "<the login search>", "exec"), made)        # noqa: S102 -- this file's own functions
        if any(code_text(inspect.unwrap(made[name]).__code__) != code_text(inspect.unwrap(globals()[name]).__code__)
               for name in LOGIN_SEARCH_PARTS):
            raise ValueError("The installed version of Founderizer differs from the version currently running.")
        # and every name that the parts read is in the program: a value or a function that the search began to read
        # and that LOGIN_SEARCH_VALUES or LOGIN_SEARCH_PARTS do not name would fail each child with a NameError
        unknown = {name for part in LOGIN_SEARCH_PARTS
                   for name in global_names(inspect.unwrap(made[part]).__code__)} - set(made) - set(dir(builtins))
        if unknown:
            raise ValueError(f"the program of the search lacks {sorted(unknown)}")
    except Exception:       # noqa: BLE001 -- no child then: the search runs here, as it always did
        print_fault()
        return None
    return program + LOGIN_SEARCH_MAIN


def global_names(code):
    """The global names that a function's code reads, also in the functions and comprehensions inside it."""
    names = {one.argval for one in dis.get_instructions(code) if one.opname in ("LOAD_GLOBAL", "LOAD_NAME")}
    for inner in code.co_consts:
        if isinstance(inner, type(code)):
            names |= global_names(inner)
    return names


def login_search_child(asks):
    """secret_spans_here of each (text, rows) of `asks`, in one child process; SEARCH_UNDONE when no child finished it
    (one passed its time, child_seconds, or two failed), and None when this process has no program for a child
    (LOGIN_SEARCH_PROGRAM): the caller then searches here, as every search ran before the child (searched_by_child).
    The child gets the rows, which hold salted hashes only, and each text as its UTF-8 bytes (with
    "surrogatepass", so that each character comes back as it was: JSON would make one character of a pair of
    surrogates and move every span after it), and gives each row's spans. A thread that waits for it holds no
    interpreter lock, so the rest of the hub goes on meanwhile. A child that fails is tried once more, one that timed
    out is not (a second child would take as long); a failure is the hub's own fault, with its place in diagnostics."""
    if LOGIN_SEARCH_PROGRAM is None or not sys.executable:
        return None
    seconds = child_seconds(asks)
    for _ in range(2):
        try:
            rows, place, texts, parts = [], {}, [], []
            for text, key in asks:
                places = []
                for row in key:
                    if row not in place:
                        place[row] = len(rows)
                        rows.append(row)
                    places.append(place[row])
                data = text.encode("utf-8", "surrogatepass")
                texts.append([len(data), places])
                parts.append(data)
            # nice 10, unless this thread holds the hub's lock: then every route waits for this child, as for no
            # other. The child's own alarm comes after this process's time for it, which decides
            head = {"rows": rows, "texts": texts, "nice": 0 if LOCK._is_owned() else 10,
                    "life": LOGIN_SEARCH_LIFE[0], "seconds": seconds + 60}
            asked = json.dumps(head).encode() + b"\n" + b"".join(parts)
            done = subprocess.run([sys.executable, "-I", "-S", "-c", LOGIN_SEARCH_PROGRAM], input=asked, env={},
                                  capture_output=True, timeout=seconds, check=True,
                                  pass_fds=(LOGIN_SEARCH_LIFE[0],))
            answers = json.loads(done.stdout)
            return [{rows[place]: [tuple(span) for span in spans] for place, spans in found} for found in answers]
        except subprocess.TimeoutExpired:
            print_fault()
            return SEARCH_UNDONE
        except Exception:       # noqa: BLE001 -- once more: a missed login is worse than a slow search
            print_fault()
    return SEARCH_UNDONE


def child_seconds(asks):
    """The most seconds of a child that searches these (text, rows): its start, and the windows that it hashes at
    SEARCH_WINDOW_SECONDS each (rows_work), SEARCH_CHILD_LEAST at least and SEARCH_CHILD_MOST at most."""
    work = sum(rows_work(text, rows) for text, rows in asks)
    return max(SEARCH_CHILD_LEAST, min(SEARCH_CHILD_MOST, SEARCH_CHILD_START + math.ceil(work * SEARCH_WINDOW_SECONDS)))


def searched_by_child(asks):
    """The spans of each (text, rows) of `asks`: a child's (login_search_child), else this process's own search. A text
    whose own search is long (SEARCH_LONG_WORK windows or more, about a second here) and that no child finished (one
    passed its time, child_seconds, or two failed) counts as holding each login of its ask, its whole text one span of
    each row: so each row that stays registered still marks it in SpanCache, and a row that comes later is searched for.
    Its search here would hold the interpreter lock for minutes or hours (the stall of 20 November 2026), and a search
    that did not end must not let a login through. Every other text of that child is searched here, and with no program
    for a child at all every text is, as before the child. An ask whose search together is long waits for a place among
    SEARCH_CHILDREN, unless its thread holds LOCK, for which every route waits. Each row of an ask is searched by its
    hash, also one with a tag (secret_spans_each), so its work counts whatever its tag (rows_work)."""
    works = [rows_work(text, rows) for text, rows in asks]
    if LOCK._is_owned() or sum(works) < SEARCH_LONG_WORK:
        found = login_search_child(asks)
    else:
        with SEARCH_CHILDREN:
            found = login_search_child(asks)
    if found is SEARCH_UNDONE:
        return [{row: [(0, len(text))] for row in dict.fromkeys(rows)} if work >= SEARCH_LONG_WORK else
                secret_spans_here(text, rows) for (text, rows), work in zip(asks, works)]
    return found or [secret_spans_here(text, rows) for text, rows in asks]


def searched_once(asks):
    """searched_by_child of these (text, rows), with one search of the same asks at a time: an ask of the same texts
    and rows while that search runs (a helper sends a delivery's files again after its own 120 s, and again) waits for
    it and takes its answer. No thread waits for the search of other texts, but a long one for a place among
    SEARCH_CHILDREN. The thread that searches gives the waiters searched_by_child's answer, so that no waiter takes a
    search that failed for one that found nothing; a waiter whose searcher ended with no answer (an exception) searches
    itself. A thread that holds LOCK joins no search of another thread, whose child runs at nice 10 behind the hub's
    own threads while every route waits for that lock: it runs its own."""
    if LOCK._is_owned():
        return searched_by_child(asks)
    mark = tuple((text_digest(text), rows) for text, rows in asks)
    with SEARCHING_LOCK:
        running = SEARCHING.get(mark)
        mine = running is None
        if mine:
            running = SEARCHING[mark] = [threading.Event(), None]
    if not mine:
        running[0].wait()
        return running[1] if running[1] is not None else searched_once(asks)
    try:
        running[1] = searched_by_child(asks)
    finally:
        with SEARCHING_LOCK:
            SEARCHING.pop(mark, None)
        running[0].set()
    return running[1]


@contextlib.contextmanager
def searched_ahead(texts):
    """Inside it, each of these texts that secret_hit searches (the text, its skeleton and its JSON-decoded form) is
    searched already, by one child for all of them when their search together is SEARCH_CHILD_WORK windows or more:
    a delivery's files, of which each one alone is small enough to be searched here, and 100 of them were 100 s of the
    interpreter lock (a review of 20 November 2026). Each ask of one of them in this thread takes its answer once."""
    key, asks = secret_key(), []
    if key:
        forms = []
        for text in texts:
            forms += hit_forms(str(text or ""))
        for text in dict.fromkeys(forms):
            missing = scan_parts(_secret_spans.missing(text, key))[1]     # a tag's search costs no child (R14)
            if missing:
                asks.append((text, missing))
    # a text whose own search reaches the bound goes to a child of its own at its ask (secret_spans_each), where the
    # sends of one delivery share it: one batch of all would be as long as the longest search and the sum of the rest
    asks = [(text, rows) for text, rows in asks if search_work(text, rows) < SEARCH_CHILD_WORK]
    found = None
    if asks and sum(search_work(text, rows) for text, rows in asks) >= SEARCH_CHILD_WORK:
        found = {(text, rows): answer for (text, rows), answer in zip(asks, searched_once(asks))}
    AHEAD.found = found
    try:
        yield
    finally:
        AHEAD.found = None


# ---------------------------------------------------------------- the caches of the search, kept for each login
#
# The search hashes each window of each run of a text for each registered login, and nothing else can find a login,
# because the hub keeps only a salted hash of each. A cache that was keyed by the whole list of logins lost every text
# at each change of that list, and at each start of the hub. On the owner's hub on 17 November 2026 the state held
# 10,052 different texts and 155 logins: searching all of them again took 5 s on the owner's Mac and some 6.5 s on the
# hub's server, and the Mac app's read of the state, which waited for it, timed out at 10 s about ten times in six
# hours: after each release that restarted the hub, when the owner added a key to the central vault, and after a
# Google Connect, which registers its login. A cache now keeps, for each text, the logins that it has searched it for
# (each by its fingerprint's digest, fingerprint_digest) and the spans of those that it found, and a new login costs
# one search of each text for that login only. scrub()'s own cache is kept in a file beside the records
# (SPANS_FILE) every SPANS_KEEP_EVERY seconds, and a start reads it back: only the texts that hold no login, by the
# digest of each text and of each login, never a text or a login itself.

SPANS_FILE = "secret-search.json"
SPANS_KEEP_EVERY = 300          # seconds between two writes of the file, when the cache has searched something new
SpanCacheInfo = collections.namedtuple("SpanCacheInfo", "hits misses maxsize currsize")


def fingerprint_digest(row, tag=None):
    """The digest of one login's fingerprint (salt, hash, length) and of its tag, if it has one (R14): 16 bytes that
    stand for the row in a cache of the search, the same in every process. A row's tag decides how the search finds it
    (scan_parts), so a text that the cache holds as searched for a row is searched for it again once its tag changes: a
    tag that a fault of the vault's or of the records made wrong found nothing, and the right one must read the text
    again. A row with no tag has the digest that it had before R14."""
    return hashlib.sha256(json.dumps(list(row) + ([tag] if tag else [])).encode()).digest()[:16]


def text_digest(text):
    """The digest of one text, for the file of the search's cache (SPANS_FILE)."""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()


class SpanCache:
    """find_secret_spans(text, key), kept for `most` texts of at most `budget` bytes in all (sys.getsizeof of each text
    and `entry` bytes for its entry; None: no bound), the last asked first, and for each text the logins that it was
    searched for. A text is searched only for the rows of key that it was not searched for before, whatever their order,
    and whatever rows key no longer holds; the spans of the rows that key holds are its answer. An entry is (the digests
    of the logins searched for, {digest: spans} of those found or None, the logins that it answered last, that answer,
    the bytes that its text counts for), and it is replaced whole, never changed: a thread that reads one meanwhile
    reads one whole entry. A text counts the bytes that it had when it came in, and gives the same back when it goes:
    sys.getsizeof of a text with a letter outside ASCII grows when sqlite3 binds it (its UTF-8 copy), and the bound
    would drift. Two threads that search the same text at the same time each search it, and each answer is right for its
    own key. hits and misses count the asks without and with a search (cache_info)."""

    def __init__(self, most, budget=None, entry=0):
        self.most, self.budget, self.entry = most, budget, entry
        self.__wrapped__ = find_secret_spans        # the search with no cache (google_secret_in)
        self.lock = threading.Lock()                # for the dicts and the counts below, never for a search
        self.cache_clear()

    def cache_clear(self):
        with self.lock:
            self.texts = collections.OrderedDict()  # text -> entry
            self.loaded = {}                # text_digest -> the logins searched for, from the file that a start read
            self.none = frozenset()         # no login searched for
            self.keys, self.sets, self.joins = {}, {self.none: self.none}, {}
            self.last = None                # (key, its digests, {digest: row}) of the last key asked with
            self.hits = self.misses = self.fresh = 0
            self.size = 0                   # the bytes of the texts in self.texts

    def cache_info(self):
        return SpanCacheInfo(self.hits, self.misses, self.most, len(self.texts))

    def same_set(self, found):
        """One frozenset for each set of digests (a set that a text was searched for), so that an entry compares its
        logins by identity."""
        with self.lock:
            if len(self.sets) > 4096:
                self.sets = {self.none: self.none}
            return self.sets.setdefault(found, found)

    def logins_of(self, key):
        """(the digests of the rows of key, {digest: row}): for the key of one scrub, which asks for each text with
        the same tuple, by its identity. Each with the row's tag (fingerprint_digest), from the map of the tags that
        secret_key makes anew at each change of a tag (SCAN["tags"]), by its identity too."""
        tags, last = SCAN["tags"], self.last
        if last is not None and last[0] is key and last[3] is tags:
            return last[1], last[2]
        got = self.keys.get(key)
        if got is None or got[2] is not tags:
            rows = {}
            for row in key:
                rows.setdefault(fingerprint_digest(row, tags.get(row)), row)
            got = (self.same_set(frozenset(rows)), rows, tags)
            with self.lock:
                if len(self.keys) > 64:
                    self.keys.clear()
                self.keys[key] = got
        self.last = (key, got[0], got[1], tags)
        return got[0], got[1]

    def unsearched(self, searched, logins, rows):
        """(the rows of logins that a text searched for `searched` was not searched for, as (digest, row) pairs, and
        what it counts as searched for after them), once for each pair of sets. After a search that is `logins`, and
        not `searched` with them: a login that the list dropped leaves the set, so a set holds one list of logins and
        no more, however often a login changes (GET /site/key makes a new one at most once in ten minutes). A login
        that comes back is searched for again."""
        pair = (searched, logins)
        got = self.joins.get(pair)
        if got is None:
            missing = logins - searched
            got = (tuple((d, rows[d]) for d in sorted(missing)), logins if missing else searched)
            with self.lock:
                if len(self.joins) > 4096:
                    self.joins.clear()
                self.joins[pair] = got
        return got

    def missing(self, text, key):
        """The rows of key that a call of this cache would search this text for now (searched_ahead), in its order."""
        if len(text) < SECRET_TEXT_LEAST or not key:
            return ()
        logins, rows = self.logins_of(key)
        with self.lock:
            entry = self.texts.get(text)
            if entry is not None and entry[2] is logins:
                return ()
        if entry is not None:
            searched = entry[0]
        else:
            loaded = self.loaded
            searched = (loaded.get(text_digest(text)) if loaded else None) or self.none
        return tuple(row for _, row in self.unsearched(searched, logins, rows)[0])

    def __call__(self, text, key):
        if len(text) < SECRET_TEXT_LEAST or not key:
            return ()
        logins, rows = self.logins_of(key)
        with self.lock:
            entry = self.texts.get(text)
            if entry is not None:
                self.texts.move_to_end(text)
                if entry[2] is logins:
                    self.hits += 1
                    return entry[3]
        if entry is not None:
            searched, found = entry[0], entry[1]
        else:
            loaded = self.loaded
            searched, found = (loaded.get(text_digest(text)) if loaded else None) or self.none, None
        missing, searched = self.unsearched(searched, logins, rows)
        if missing:
            more = secret_spans_each(text, tuple(row for _, row in missing))
            digests = {row: d for d, row in missing}
            found = {d: spans for d, spans in (found or {}).items() if d in logins}     # as searched is now
            found.update((digests[row], tuple(spans)) for row, spans in more.items())
            found = found or None
        answer = tuple(sorted(span for d, spans in found.items() if d in logins for span in spans)) if found else ()
        with self.lock:
            if missing:
                self.misses += 1
                self.fresh += 1
            else:
                self.hits += 1
            held = self.texts.get(text)
            counted = sys.getsizeof(text) + self.entry if held is None else held[-1]
            if held is None:
                self.size += counted
            self.texts[text] = (searched, found, logins, answer, counted)
            self.texts.move_to_end(text)
            while self.texts and (len(self.texts) > self.most or self.budget is not None and self.size > self.budget):
                self.size -= self.texts.popitem(last=False)[1][-1]
        return answer

    def write_spans(self, path):
        """Write the file of this cache when it searched something since the last write: for each text that holds no
        login it was searched for, the digest of the text and the digests of those logins, the last asked first, and
        then what the file of the start held for texts not asked since, `most` in all. A text that holds a login is
        searched again after a start. The file says which code of the search made it (search_version), and a start
        of other code reads none of it. True when it wrote."""
        version = search_version()
        with self.lock:
            fresh = self.fresh
            if not fresh or not version:
                return False
            entries, loaded = list(self.texts.items()), dict(self.loaded)
        kept = {}
        for text, (searched, found, *_) in reversed(entries):
            if not found:
                kept.setdefault(text_digest(text), searched)
        for digest, searched in loaded.items():
            if len(kept) >= self.most:
                break
            kept.setdefault(digest, searched)
        sets, texts = {}, []
        for digest, searched in kept.items():
            texts.append([digest.hex(), sets.setdefault(searched, len(sets))])
        write_owner_file(path, json.dumps({"search": version, "sets": [sorted(d.hex() for d in s) for s in sets],
                                           "texts": texts}, separators=(",", ":")))
        with self.lock:
            self.fresh -= fresh
        return True

    def read_spans(self, path):
        """What the file of this cache says, for the texts that a read asks for from now on: how many texts. A file
        that is not there, that does not parse, or that another code of the search wrote, says nothing."""
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or not search_version() or data.get("search") != search_version():
                return 0
            sets = []
            for logins in data["sets"]:
                digests = frozenset(bytes.fromhex(d) for d in logins)
                if any(len(d) != 16 for d in digests):
                    raise ValueError("a login's digest is not 16 bytes")
                sets.append(self.same_set(digests))
            loaded = {}
            for digest, at in data["texts"][:self.most]:
                if len(bytes.fromhex(digest)) != 32 or type(at) is not int or not 0 <= at < len(sets):
                    raise ValueError("a text's line is not a digest and a set")
                loaded[bytes.fromhex(digest)] = sets[at]
        except FileNotFoundError:
            return 0
        except Exception as e:      # only a cache: a file that cannot be read never stops a start (RecursionError too)
            print(f"WARNING: the hub did not read its cache of the search for logins, {path}: {e!r}", flush=True)
            return 0
        with self.lock:
            self.loaded = loaded
        return len(loaded)


# What the search finds (secret_spans_each), and what a line of the file of its cache means (SpanCache): a change of
# any of these is another version of the search, and a start does not read a file of another. test_state_read.KeptSearch
# holds that every name that these read is here, a builtin, a module or one that only passes the answers on.
SEARCH_CODE = ("secret_spans_each", "secret_spans_here", "login_search_child", "searched_by_child", "search_work",
               "login_search_program", "global_names", "rest_ends", "long_runs", "run_least", "fingerprint_digest",
               "text_digest", "SpanCache", "rows_work", "scan_parts", "scan_index", "scan_spans", "scan_check",
               "scan_run", "scan_marks", "scan_mixed", "scan_low", "scan_class")


def code_text(value):
    """What a code object does, as bytes that are the same in each process of one Python: its bytecode, the names it
    reads, and its constants, a code object inside it as one of its own, and a set's members in one order (a string's
    hash, and so a set's order, changes from one process to the next). Not its lines: a move of the code is no
    change."""
    if isinstance(value, type(code_text.__code__)):
        return b"\0".join([value.co_code, repr((value.co_names, value.co_varnames, value.co_freevars, value.co_cellvars,
                                                 value.co_flags, value.co_argcount, value.co_posonlyargcount,
                                                 value.co_kwonlyargcount)).encode()] +
                          [code_text(c) for c in value.co_consts])
    if isinstance(value, (frozenset, set)):
        return b"{" + b",".join(sorted(code_text(v) for v in value)) + b"}"
    if isinstance(value, tuple):
        return b"(" + b",".join(code_text(v) for v in value) + b")"
    return repr(value).encode()


LOGIN_SEARCH_PROGRAM = login_search_program()      # at the import: the search of the code that this process runs
# the parts are in SEARCH_CODE, by their code, and the names that make the child's program here; SEARCH_LONG_WORK
# decides which text that no child finished counts as a login (searched_by_child)
SEARCH_VALUES = LOGIN_SEARCH_VALUES + ("LOGIN_SEARCH_MAIN", "LOGIN_SEARCH_VALUES", "LOGIN_SEARCH_PARTS",
                                       "SEARCH_LONG_WORK", "SCAN_SPACE", "SCAN_LAST_SPACE", "SCAN_CHUNK", "SCAN_SHIFTS",
                                       "SCAN_FIX", "SCAN_VERSION", "SCAN_MARKS", "SCAN_WINDOW", "SCAN_TAGGED_LEAST",
                                       "SCAN_MISSES_MOST", "SCAN_CHECKS_MOST", "SCAN_STRAYS_PER_HASH", "SCAN_SOUND")


@functools.lru_cache(maxsize=1)
def search_version():
    """The version of the search: a digest of the code that this process runs (SEARCH_CODE, each function of a class,
    with its default values), of its values (SEARCH_VALUES), and of the Python and the Unicode tables that run it (a
    letter or a space of rest_ends and long_runs). Not the text of hub.py, which a release changes on the disk before
    the hub starts again."""
    h = hashlib.sha256(repr((sys.version, unicodedata.unidata_version)).encode())
    for name in SEARCH_CODE:
        found = globals()[name]
        for fn in ([v for _, v in sorted(vars(found).items()) if callable(v)] if isinstance(found, type) else [found]):
            fn = inspect.unwrap(fn)
            h.update(b"\0" + code_text(fn.__code__) + code_text((fn.__defaults__, fn.__kwdefaults__)))
    for name in SEARCH_VALUES:
        h.update(b"\0" + repr(getattr(globals()[name], "pattern", globals()[name])).encode())
    return h.hexdigest()


def spans_keeper(path):
    """The thread that writes the file of scrub()'s cache (SpanCache.write_spans)."""
    while True:
        time.sleep(SPANS_KEEP_EVERY)
        try:
            _scrub_spans.write_spans(path)
        except Exception:
            print_fault()


def spans_kept(db_path):
    """At the start: scrub()'s cache reads its file beside the records, and a thread keeps it from then on."""
    path = os.path.join(os.path.dirname(os.path.abspath(db_path)), SPANS_FILE)
    search_version()            # of the code that runs now: a release can change hub.py on the disk later
    _scrub_spans.read_spans(path)
    threading.Thread(target=spans_keeper, args=(path,), name="search-cache", daemon=True).start()


_secret_spans = SpanCache(SECRET_SPANS_KEPT)
_scrub_spans = SpanCache(SCRUB_SPANS_KEPT, SCRUB_SPANS_BYTES, SPAN_ENTRY_BYTES)


def spans_of(text, key):
    """find_secret_spans of one text: through scrub()'s own cache for a text of up to SCRUB_TEXT_MOST characters while
    this thread runs a scrub, and through the general cache for every other text, as every text went before."""
    if len(text) <= SCRUB_TEXT_MOST and getattr(SCRUB, "key", None) is not None:
        return _scrub_spans(text, key)
    return _secret_spans(text, key)


def secret_spans(text, key=None):
    key = secret_key() if key is None else key
    return list(spans_of(str(text or ""), key)) if key else []


# The ASCII bytes that hidden.skeleton keeps: an ASCII text of these alone is its own skeleton. Asked of
# hidden.skeleton itself, at the import, so the two cannot differ.
LOGIN_ASCII_KEPT = bytes(b for b in range(128) if hidden.skeleton(f"a{chr(b)}a") == f"a{chr(b)}a")


def ascii_kept(text):
    """True for an ASCII text with no control character, which is its own skeleton as hidden.skeleton gives it: its
    bytes tell that in a fifth of the time of that regex (6 ms for 10 MiB, R14), a MiB at a time, so that no copy of a
    long text is made whole."""
    return text.isascii() and not any(text[at:at + BYTES_CHUNK].encode("ascii").translate(None, LOGIN_ASCII_KEPT)
                                      for at in range(0, len(text), BYTES_CHUNK))


def login_skeleton(text):
    """hidden.skeleton of a text for the search of a login, or the text itself when the skeleton fails: a new part
    never stops the work that it helps. An ASCII text with no control character is its own skeleton (ascii_kept)."""
    if ascii_kept(text):
        return text
    try:
        return hidden.skeleton(text)
    except Exception:       # noqa: BLE001 -- the search goes on with the text as it came
        return text


def secret_hit(*texts):
    """True when any text holds a registered login, also inside JSON-escaped text, and also one whose last dots a
    name dropped (find_secret_spans). A text shorter than SECRET_TEXT_LEAST is not looked up: of the 9,144 texts of
    the first fleet's state, 3,093 had fewer than 8 characters.

    It also reads the skeleton of the text and of its JSON-decoded form (hidden.skeleton): a character that the strip
    keeps (one escape form of a zero-width space, a bidi mark in a text with right-to-left letters, a control
    character) can stand inside a login, and the search finds a login only whole. Ordinary text costs nothing more:
    its skeleton is the same object, and a text with no backslash has no decoded form."""
    key = secret_key()
    if not key:
        return False
    return any(spans_of(form, key) for text in texts for form in hit_forms(str(text or "")))


def hit_forms(text):
    """The deduplicated forms of a text that secret_hit searches, in its order: the text, its skeleton where that
    differs, and for a text with a backslash its JSON-decoded form, that form's skeleton, and (when the skeleton
    differs and holds a backslash) the JSON-decoded skeleton and its skeleton (Z3 INV-07A/B)."""
    if len(text) < SECRET_TEXT_LEAST:
        return []
    forms = [text]
    bare = login_skeleton(text)
    if bare is not text and bare not in forms:
        forms.append(bare)
    if "\\" in text:
        plain = json_plain(text)
        if plain not in forms:
            forms.append(plain)
        pbare = login_skeleton(plain)
        if pbare is not plain and pbare not in forms:
            forms.append(pbare)
        if bare is not text and "\\" in bare:
            bplain = json_plain(bare)
            if bplain not in forms:
                forms.append(bplain)
                bpbare = login_skeleton(bplain)
                if bpbare is not bplain and bpbare not in forms:
                    forms.append(bpbare)
    return forms


# The search for logins before LOCK (the coordinator's pick (b) of 28 November 2026, after the knowledge key fix): a
# team plan and an owner file's text can be 2 MiB, and the search costs about 0.3 s for each MiB and each login under
# LOCK (one crafted run of 2 MiB with 155 logins: 107 s; with a backslash and a zero-width space: 443 s). The search
# runs before LOCK and fills its cache for each login (SpanCache), and the check under LOCK reads that cache: it is
# whole, because a pass counts only for the same text and the same logins, and a login saved in between is searched
# again. A search that the cache lacks is never done under LOCK past LOGIN_LOCK_WORK: the check then refuses with words
# to try again (TeamPassing, or LOGIN_PASSING to the manager), writes nothing, and starts that search outside LOCK
# (logins_warm_later). One search for all the logins in place of one for each is not cheap: each login's hash has a
# salt of its own (fingerprint_salt), so each window is hashed once for each login.
# The most search work that a check under LOCK does for logins that the cache lacks, in characters of a form times
# logins: one new login over the four forms of the largest plan (TEAM_PLAN_CHARS each, about 2.4 s to 3 s), as the
# coordinator's condition asks (a login saved in between is searched again under LOCK); past it, the check refuses with
# words to try again. Decided by the missing logins' work and not by the text's length, so one new login does not make
# every large text wait (the security reader of piece (b), S1). Four times TEAM_PLAN_CHARS (2 MiB + 64 KiB), written
# here as its number, which test_team_changes holds to it (the validator's round 6, S1: 8 MiB was less than one login
# over four forms of the largest plan).
LOGIN_LOCK_WORK = 4 * (2 * 1024 * 1024 + 64 * 1024)
LOGIN_PASSING = "The hub is still searching this text for registered logins. Try again in a minute."
LOGIN_PASSING_OWNER = "the hub is still checking the new text for logins"
LOGINS_WARMING = set()                  # the digests of the texts whose search runs in a thread now
LOGINS_WARMING_LOCK = threading.Lock()


def logins_unsearched(*texts):
    """The search work that secret_hit of these texts would do now, in characters of a form times the logins that the
    search's cache does not hold for that form (SpanCache.missing): 0 when it costs no search, and 0 with no
    registered login. The logins that their tags find count as one (R14): one pass of the form finds all of them."""
    key = secret_key()
    return sum(len(form) * scan_logins(_secret_spans.missing(form, key)) for text in texts
               for form in hit_forms(str(text or ""))) if key else 0


def scan_logins(key):
    """The rows of key as the search's work counts them: each that its hash finds, and one for all that their tags find
    (scan_parts)."""
    fast, slow = scan_parts(key)
    return len(slow) + bool(fast)


def logins_searched(*texts):
    """True when secret_hit of these texts costs no search now (logins_unsearched)."""
    return not logins_unsearched(*texts)


def logins_search_ahead(*texts):
    """Fill the search's cache with every form of these texts, outside LOCK, for every login: the answers are dropped,
    and the check under LOCK reads them from the cache. Each form is searched, also after one that holds a login:
    secret_hit stops at the first, and the forms after it would stay unsearched, so a text with a login would wait
    for ever (the security reader of piece (b), M1). A fault stops nothing: the check under LOCK searches then. It
    searches nothing when this thread holds LOCK: the tick's pass of the pressed plans calls team_plan_ahead under it
    (team_plans_retry), and there the check's own bound decides (logins_or_passing; its reader's round 2, M2)."""
    key = secret_key()
    if not key or LOCK._is_owned():
        return
    try:
        for text in texts:
            for form in hit_forms(str(text or "")):
                spans_of(form, key)
    except Exception:
        print_fault()


def logins_warm_later(*texts):
    """Start the search of these texts in a thread of its own, once for the same texts at a time."""
    digest = hashlib.sha256("\0".join(str(t or "") for t in texts).encode("utf-8", "surrogatepass")).hexdigest()
    with LOGINS_WARMING_LOCK:
        if digest in LOGINS_WARMING:
            return
        LOGINS_WARMING.add(digest)

    def run():
        try:
            logins_search_ahead(*texts)
        finally:
            with LOGINS_WARMING_LOCK:
                LOGINS_WARMING.discard(digest)
    threading.Thread(target=run, name="logins-ahead", daemon=True).start()


def logins_or_passing(*texts, spent=None):
    """Under LOCK, before a check that searches these texts: a TeamPassing when the search that the cache lacks is
    more than LOGIN_LOCK_WORK, after it started that search outside LOCK; else nothing, and the check searches what is
    small, cached, or a few new logins. spent: a dict that one plan's checks share, so their sum counts."""
    work = logins_unsearched(*texts)
    if spent is not None:               # one budget for all the checks of one plan (its fit reader's S2)
        spent["login_work"] = work = spent.get("login_work", 0) + work
    if work > LOGIN_LOCK_WORK:
        logins_warm_later(*texts)
        raise TeamPassing(LOGIN_PASSING, LOGIN_PASSING_OWNER)


# A file's bytes that are not UTF-8 hold logins too. The delivery of a task's files searched only a file that decoded
# as UTF-8 and committed every other one with no search, so a login in a UTF-16 file (what PowerShell's > writes, and
# Notepad's and Excel's "Unicode"), in a UTF-32 file or in a text with one bad byte reached the configuration ref, which
# every agent reads (a review of 20 November 2026). bytes_texts gives the search the texts of such bytes, and every file
# is searched in them. A picture's bytes are nearly random: 42 in 100 of them are not UTF-8, and the search, which hashes
# every window of each run for each login, would read most of them, since a run ends only at a space. So their text is
# only their runs of printable ASCII (0.2 in 100 of the bytes of a picture), which a mask and bytes.find find: 37 ms for
# 24 MiB of random bytes here, where a regex took 298 ms of the request's thread (and the three of the first design
# 1.07 s). The count that tells a picture stops when it has found too many bad bytes, after about a third of them.
BYTES_CHUNK = 1024 * 1024       # the bytes that one step of the count decodes (utf8_text)
BYTES_BAD_MOST = 8              # a text: at most one byte in 8 is not UTF-8 (in a picture, 42 in 100 are not),
BYTES_BAD_FEW = 256             # or at most 256 bytes, as in a short file of Latin letters in Windows-1252 (bytes
                                # that are not text count as one only up to about 600 bytes, which cost little)
BYTES_WIDE_BAD_MOST = 128       # a text in a BOM's code: at most one character in 128 (and one more) is U+FFFD, where
                                # random bytes give one in 32 of UTF-16 and nearly all of UTF-32
BYTES_RUNS_MOST = 65536         # the runs that ascii_runs takes one by one: then one translate of all the bytes, as a
                                # file of short words with no space (b"abcdefgh\xff\xff" again and again) took 1.8 s
BYTES_PRINTABLE = bytes(0x61 if 0x21 <= b <= 0x7E else 0x20 for b in range(256))    # "a" for each printable byte
BYTES_LINES = bytes(b if 0x21 <= b <= 0x7E else 0x0A for b in range(256))           # a line break for every other one
BYTES_BOMS = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"), (b"\xff\xfe", "utf-16"),
              (b"\xfe\xff", "utf-16"))      # UTF-32's first: its little-endian mark starts as UTF-16's does


def bytes_texts(data):
    """The texts in which secret_hit finds the logins of a file's bytes: its text when the bytes are UTF-8, as always.
    Other bytes are read without their zero bytes, which UTF-16 and UTF-32 put beside each ASCII character:

    - bytes that are text (at most one in BYTES_BAD_MOST, or BYTES_BAD_FEW, is not UTF-8: utf8_text): their
      Windows-1252 (Latin-1 and Windows text, and a Latin letter of UTF-16 or UTF-32, which is its own byte beside zero
      bytes), and their UTF-8 with U+FFFD for each bad byte when it holds a letter outside ASCII (a UTF-8 text with a
      bad byte; without such a letter, the Windows-1252 text holds the same ASCII characters in the same places, and
      only the rest of a login whose final dots a name dropped is not found there right before a Latin letter);
    - any other bytes (a picture): their runs of LOGIN_LEAST or more printable ASCII characters (ascii_runs), as no
      registered login is shorter (fingerprint_items, POST /secrets);
    - bytes with a zero byte: also their runs with each zero byte as the end of a run, for a login with no length,
      which is a whole token of letters and digits: removed, a zero byte joins it to the next string (C strings);
    - bytes that start with a byte order mark of UTF-16 or UTF-32: also the text of that code, when at most one
      character in BYTES_WIDE_BAD_MOST of it is U+FFFD (Cyrillic, Chinese and the euro sign of UTF-16 and UTF-32).

    Not found: a login with a letter outside ASCII in bytes that are not text (a picture), and with a letter beyond
    Latin-1 in UTF-16 or UTF-32 with no byte order mark or in another code page (Windows-1251, Shift-JIS, GBK); a login
    in packed text (a zip, an Office file, a PDF's compressed streams, a PNG's compressed text), which the readers of a
    chat app's file and of a delivered file unpack (inbound_pieces, packed_refusal), or in text that no reader of the hub
    unpacks (gzip and a .tar.gz, 7z, xz, a GIF's or a WebP's text), or written in another code (base64, hex, UTF-7); a
    login in bytes that are not text with a character inside it that is not printable ASCII (a hidden character, such
    as a zero-width space)."""
    try:
        return [data.decode("utf-8")]
    except UnicodeDecodeError:
        pass
    bare, texts = data.replace(b"\0", b""), []
    text = utf8_text(bare, max(len(bare) // BYTES_BAD_MOST, BYTES_BAD_FEW))
    if text is None:
        texts.append(ascii_runs(bare))
    else:
        if not text.replace("\ufffd", "").isascii():
            texts.append(text)
        texts.append(bare.decode("cp1252", "replace"))
    if b"\0" in data:
        texts.append(ascii_runs(data))
    for mark, code in BYTES_BOMS:
        if data.startswith(mark):
            wide = data.decode(code, "replace")
            if wide.count("\ufffd") * BYTES_WIDE_BAD_MOST <= len(wide) + BYTES_WIDE_BAD_MOST:
                texts.append(wide)
            break
    return texts


def utf8_text(data, most):
    """The bytes as UTF-8 with U+FFFD for each bad one, or None as soon as more than `most` of them are bad: the count
    of a picture stops after about a third of its bytes, a step of BYTES_CHUNK at a time."""
    decoder, parts, bad = codecs.getincrementaldecoder("utf-8")("replace"), [], 0
    for at in range(0, len(data), BYTES_CHUNK):
        parts.append(decoder.decode(data[at:at + BYTES_CHUNK], at + BYTES_CHUNK >= len(data)))
        bad += parts[-1].count("\ufffd")
        if bad > most:
            return None
    return "".join(parts)


def ascii_runs(data):
    """The runs of LOGIN_LEAST or more printable ASCII characters in bytes, one on each line: a mask of the bytes with
    "a" for each printable one, in which bytes.find finds each run's start and its end (a space of the mask). Past
    BYTES_RUNS_MOST runs, all the bytes with a line break for each one that is not printable, which reads the same."""
    mask, least, runs = data.translate(BYTES_PRINTABLE), b"a" * LOGIN_LEAST, []
    start = mask.find(least)
    while start >= 0:
        if len(runs) >= BYTES_RUNS_MOST:
            return data.translate(BYTES_LINES).decode("ascii")
        end = mask.find(b" ", start + LOGIN_LEAST)
        end = len(mask) if end < 0 else end
        runs.append(data[start:end])
        start = mask.find(least, end)
    return b"\n".join(runs).decode("ascii")


# A delivered file is searched for logins one window of its bytes at a time (bytes_hold_login), and never whole: the
# check of a delivery of 24 MiB (3 files of 8 MiB) held each file whole, and its texts, and so 24 MiB and more of the
# hub's memory (the R15 validator's finding 3, 1 December 2026). The forms of each window are the ones that
# bytes_texts gives for the whole file (BytesFacts: what the file is, counted while its bytes come), and each window
# also reads again the last bytes of the one before it (bytes_overlap), so a login that lies across two windows lies
# whole in the second. A window's own edges can only find more, never less: a run that a window cuts is a run of its
# own there.
BYTES_WINDOW = 256 * 1024       # the new bytes of one window
BYTES_OVERLAP = 16 * 1024       # the bytes of the window before that it reads again, at least
BYTES_STEP = 256 * 1024         # the bytes that one step of BytesFacts decodes
# a byte order mark (BYTES_BOMS) -> its code without a mark, and the bytes of one unit: a later window decodes its
# bytes from the place of a unit (window_texts)
BYTES_WIDE = {b"\xff\xfe\x00\x00": ("utf-32-le", 4), b"\x00\x00\xfe\xff": ("utf-32-be", 4),
              b"\xff\xfe": ("utf-16-le", 2), b"\xfe\xff": ("utf-16-be", 2)}


class BytesFacts:
    """What bytes_texts decides from all the bytes of a file, counted a piece at a time (update) while they come in
    (blobs_in, helper_outputs), with at most BYTES_STEP bytes decoded at once: whether they are UTF-8, and else
    whether they are text, whether their text holds a letter outside ASCII, whether they hold a zero byte, and the code
    of a byte order mark whose text window_texts reads. done() gives them, as a dict."""

    def __init__(self):
        self.size = self.nuls = self.bad = self.wide_bad = self.wide_len = 0
        self.utf8, self.wider, self.first, self.mark = True, False, b"", None
        self.strict = codecs.getincrementaldecoder("utf-8")("strict")
        self.loose = codecs.getincrementaldecoder("utf-8")("replace")
        self.wide = None

    def update(self, data):
        view = memoryview(data)
        for at in range(0, len(view), BYTES_STEP):
            self.step(bytes(view[at:at + BYTES_STEP]))
        return self

    def step(self, part, final=False):
        self.size += len(part)
        self.nuls += part.count(0)
        if self.utf8:
            try:
                self.strict.decode(part, final)
            except UnicodeDecodeError:
                self.utf8 = False
        text = self.loose.decode(part.replace(b"\0", b""), final)
        self.bad += text.count("\ufffd")
        if not self.wider and not text.isascii():
            self.wider = not text.replace("\ufffd", "").isascii()
        if self.mark is None:
            self.first += part
            if len(self.first) >= 4 or final:
                self.marked(final)
        elif self.wide is not None:
            self.wide_text(part, final)

    def marked(self, final):
        """The first 4 bytes are here, or all of them: the code of their byte order mark, as bytes_texts reads it."""
        self.mark = False
        for mark, code in BYTES_BOMS:
            if self.first.startswith(mark):
                self.mark, self.wide = mark, codecs.getincrementaldecoder(code)("replace")
                break
        first, self.first = self.first, b""
        if self.wide is not None:
            self.wide_text(first, final)

    def wide_text(self, part, final):
        text = self.wide.decode(part, final)
        self.wide_bad += text.count("\ufffd")
        self.wide_len += len(text)

    def done(self):
        self.step(b"", True)
        bare = self.size - self.nuls
        wide = self.wide is not None and \
            self.wide_bad * BYTES_WIDE_BAD_MOST <= self.wide_len + BYTES_WIDE_BAD_MOST
        return {"utf8": self.utf8, "binary": self.bad > max(bare // BYTES_BAD_MOST, BYTES_BAD_FEW),
                "wider": self.wider, "nul": self.nuls > 0,
                "wide": (*BYTES_WIDE[self.mark], len(self.mark)) if wide else None}


def window_texts(data, at, facts):
    """bytes_texts' texts of one window of a file, `data` from the file's byte `at` on, by the facts of the whole file
    (BytesFacts.done)."""
    if facts["utf8"]:
        return [data.decode("utf-8", "replace")]
    bare, texts = data.replace(b"\0", b""), []
    if facts["binary"]:
        texts.append(ascii_runs(bare))
    else:
        if facts["wider"]:
            texts.append(bare.decode("utf-8", "replace"))
        texts.append(bare.decode("cp1252", "replace"))
    if facts["nul"]:
        texts.append(ascii_runs(data))
    if facts["wide"]:               # from the first whole unit of the code on: the mark, or a unit's start
        code, unit, mark = facts["wide"]
        texts.append(data[mark - at if at < mark else -at % unit:].decode(code, "replace"))
    return texts


def bytes_overlap(key):
    """The bytes that each window reads again of the one before it: BYTES_OVERLAP, or 16 for each character of the
    longest login, where JSON escapes (6 bytes) and hidden characters make a login longer in the bytes."""
    return max([BYTES_OVERLAP] + [16 * n for _, _, n in key if n])


def byte_windows(pieces, over):
    """(the bytes of one window, its first byte's place in the file) of the bytes that `pieces` gives, BYTES_WINDOW new
    bytes in each and the last `over` bytes of the window before: at most a window and one piece in memory. A letter
    that a window's edge cuts is U+FFFD there, and whole in the next window."""
    buf, at, searched = bytearray(), 0, 0       # searched: the bytes at buf's start that a window has given
    for piece in pieces:
        buf += piece
        del piece                       # buf holds its bytes: none of a piece of before while the next one comes
        while len(buf) >= over + BYTES_WINDOW:
            yield bytes(memoryview(buf)[:over + BYTES_WINDOW]), at     # one copy (a slice of buf would be a second)
            del buf[:BYTES_WINDOW]
            at, searched = at + BYTES_WINDOW, over
    if len(buf) > searched:
        yield bytes(buf), at


# The bytes of the texts of a send's short windows that LoginSearch keeps for one search together (sys.getsizeof: a
# letter outside Latin-1 takes 2 or 4 bytes of a text): a bound of the hub's memory
LOGIN_BATCH = 512 * 1024


class LoginSearch:
    """The search for registered logins in the files of one send (helper_outputs), each file one window at a time
    (byte_windows, window_texts, hit_forms), as secret_hit searches the texts of a whole file (bytes_texts). A form
    whose own search is long (SEARCH_CHILD_WORK windows or more) goes to a child of its own, as secret_spans_each sends
    it; the short ones of all the files are kept and searched together, in one child when their search together is
    long (searched_once), as searched_ahead did with the texts of whole files: 100 short files searched one by one in
    the hub were 100 s of its interpreter lock (a review of 20 November 2026). At most LOGIN_BATCH of them wait, so the
    hub holds no file and no batch of them whole. No cache of the search keeps a form: a cache keeps each text whole.
    `hits`: the names of the files that hold a login, whole once flush() has run. `stop`: called before each search of
    a form, and raises to end them all (page_secret_check).

    The rows that their tags find (scan_parts, R14) are searched here, in one pass of each form for all of them
    (scan_spans), and only the others by their hashes, with those whose tags' checks missed too often in that form, as
    secret_spans_each searches a text. Until round 8 of R14 every row of each form was searched by its hash, and the
    work of a form counted only the rows with no tag (search_work): with every row tagged, each window of a delivery
    was hashed for every login in the hub's own process, the stall of 20 November 2026 again."""

    def __init__(self, key=None, stop=lambda: None):
        self.key = tuple(secret_key() if key is None else key)
        self.stop = stop
        self.tagged, self.hashed = scan_parts(self.key)
        self.asks, self.size, self.hits = [], 0, set()
        self.over = bytes_overlap(self.key) if self.key else 0

    def file(self, name, pieces, facts):
        """Search the file `name` whose bytes `pieces` gives, with the facts of all its bytes (BytesFacts.done). Every
        piece is read also when no login is registered, so a blob's pieces are all checked (blob_pieces), and a
        BlobFault of them comes through; a file found to hold a login is read no further."""
        pieces = iter(pieces)
        try:
            if not self.key:
                for _ in pieces:
                    pass
                return
            over = self.over
            raw_buf, raw_at, raw_searched = bytearray(), 0, 0
            # CEX-19: stream NUL-stripped, skeleton-stripped, and JSON-escape-stripped carry buffers across every
            # decoded text stream (UTF-8, cp1252, wider UTF-8, UTF-16/UTF-32) in O(BYTES_WINDOW) memory so > bytes_overlap
            # padding of NUL, invisible/control chars, or JSON escapes across a 256 KiB boundary cannot evade detection.
            utf8 = bool(facts["utf8"])
            track_bare = (not utf8) and bool(facts["nul"])
            bare_buf, bare_searched = (bytearray(), 0) if track_bare else (None, 0)

            def scan_texts(texts):
                for text in texts:
                    for form in hit_forms(text):
                        if name not in self.hits:
                            self.form(name, form)

            def bare_texts(bare):
                if facts["binary"]:
                    return [ascii_runs(bare)]
                out = [bare.decode("utf-8", "replace")] if facts["wider"] else []
                out.append(bare.decode("cp1252", "replace"))
                return out

            def raw_only_texts(data, at):
                out = [ascii_runs(data)]
                if facts["wide"]:
                    code, unit, mark = facts["wide"]
                    out.append(data[mark - at if at < mark else -at % unit:].decode(code, "replace"))
                return out

            hits = self.hits

            class _SkelStream:
                def __init__(self, codec_name, skip=0):
                    self.dec = codecs.getincrementaldecoder(codec_name)("replace")
                    self.skip = skip
                    self.started = False
                    self.sbuf = self.stail = ""
                    self.sused, self.ssearched = False, 0
                    self.jcarry = self.jbuf = self.jtail = ""
                    self.jused, self.jsearched = False, 0

                def feed(self, raw_bytes, final=False):
                    if not final and self.skip:
                        if len(raw_bytes) <= self.skip:
                            self.skip -= len(raw_bytes)
                            return
                        raw_bytes = raw_bytes[self.skip:]
                        self.skip = 0
                    chunk = self.dec.decode(raw_bytes, final)
                    if chunk:
                        if not self.started:
                            self.started = True
                            # SHOULD-3: a single leading UTF-8 BOM alone must not double-scan the whole file.
                            if chunk.startswith("\ufeff"):
                                chunk = chunk[1:]
                                if not chunk:
                                    return
                        sk = login_skeleton(chunk)
                        if sk is not chunk and not self.sused:
                            self.sused = True
                            self.sbuf = self.stail
                            self.ssearched = 0
                        del chunk
                        if self.sused:
                            self.sbuf += sk
                            while len(self.sbuf) >= over + BYTES_WINDOW:
                                scan_texts([self.sbuf[:over + BYTES_WINDOW]])
                                self.sbuf = self.sbuf[BYTES_WINDOW:]
                                self.ssearched = over
                                if name in hits:
                                    return
                        elif over:
                            self.stail = (self.stail + sk)[-over:]
                        s = self.jcarry + sk
                        del sk
                        if not final and "\\" in s[-11:]:
                            m = JSON_ESCAPE_TAIL.search(s)
                            if m:
                                bs, idx = 0, m.start() - 1
                                while idx >= 0 and s[idx] == "\\":
                                    bs += 1
                                    idx -= 1
                                if bs % 2 == 1:
                                    m2 = JSON_ESCAPE_TAIL.search(s, m.start() + 1)
                                    cut = m2.start() if m2 else len(s)
                                else:
                                    cut = m.start()
                                head, self.jcarry = s[:cut], s[cut:]
                            else:
                                head, self.jcarry = s, ""
                        else:
                            head, self.jcarry = s, ""
                        del s
                        if head:
                            jp = login_skeleton(json_plain(head)) if "\\" in head else head
                            if len(jp) < len(head) and not self.jused:
                                self.jused = True
                                self.jbuf = self.jtail
                                self.jsearched = 0
                            del head
                            if self.jused:
                                self.jbuf += jp
                                while len(self.jbuf) >= over + BYTES_WINDOW:
                                    scan_texts([self.jbuf[:over + BYTES_WINDOW]])
                                    self.jbuf = self.jbuf[BYTES_WINDOW:]
                                    self.jsearched = over
                                    if name in hits:
                                        return
                            elif over:
                                self.jtail = (self.jtail + jp)[-over:]
                            del jp
                    if final:
                        if self.jcarry:
                            jp = login_skeleton(json_plain(self.jcarry)) if "\\" in self.jcarry else self.jcarry
                            if len(jp) < len(self.jcarry) and not self.jused:
                                self.jused = True
                                self.jbuf = self.jtail
                                self.jsearched = 0
                            if self.jused:
                                self.jbuf += jp
                            self.jcarry = ""
                        if self.sused and len(self.sbuf) > self.ssearched and name not in hits:
                            scan_texts([self.sbuf])
                        if self.jused and len(self.jbuf) > self.jsearched and name not in hits:
                            scan_texts([self.jbuf])

            raw_streams = []
            bare_streams = []
            ascii_raw_streams = []
            ascii_bare_streams = []
            if utf8:
                raw_streams.append(_SkelStream("utf-8"))
            else:
                if facts["binary"]:
                    ascii_bare_streams.append(_SkelStream("ascii"))
                    if facts["nul"]:
                        ascii_raw_streams.append(_SkelStream("ascii"))
                else:
                    bare_streams.append(_SkelStream("cp1252"))
                    if facts["wider"]:
                        bare_streams.append(_SkelStream("utf-8"))
                if facts["wide"]:
                    code, _unit, mark = facts["wide"]
                    raw_streams.append(_SkelStream(code, skip=mark))

            step = BYTES_WINDOW // 2
            for piece in pieces:
                with memoryview(piece) as view:
                    del piece
                    for off in range(0, len(view), step):
                        sub = bytes(view[off:off + step])
                        raw_buf += sub
                        bare_piece = sub.replace(b"\0", b"") if (track_bare or ((bare_streams or ascii_bare_streams) and facts["nul"])) else sub
                        if track_bare:
                            bare_buf += bare_piece
                        for st in raw_streams:
                            st.feed(sub, False)
                            if name in self.hits:
                                return
                        for st in bare_streams:
                            st.feed(bare_piece, False)
                            if name in self.hits:
                                return
                        if ascii_raw_streams:
                            raw_ascii = sub.translate(BYTES_LINES)
                            for st in ascii_raw_streams:
                                st.feed(raw_ascii, False)
                                if name in self.hits:
                                    return
                            del raw_ascii
                        if ascii_bare_streams:
                            bare_ascii = bare_piece.translate(BYTES_LINES)
                            for st in ascii_bare_streams:
                                st.feed(bare_ascii, False)
                                if name in self.hits:
                                    return
                            del bare_ascii
                        del sub, bare_piece
                        while len(raw_buf) >= over + BYTES_WINDOW:
                            win = bytes(memoryview(raw_buf)[:over + BYTES_WINDOW])
                            scan_texts(raw_only_texts(win, raw_at) if track_bare else window_texts(win, raw_at, facts))
                            del win
                            del raw_buf[:BYTES_WINDOW]
                            raw_at, raw_searched = raw_at + BYTES_WINDOW, over
                            if name in self.hits:
                                return
                        if track_bare:
                            while len(bare_buf) >= over + BYTES_WINDOW:
                                win = bytes(memoryview(bare_buf)[:over + BYTES_WINDOW])
                                scan_texts(bare_texts(win))
                                del win
                                del bare_buf[:BYTES_WINDOW]
                                bare_searched = over
                                if name in self.hits:
                                    return
            if len(raw_buf) > raw_searched and name not in self.hits:
                win = bytes(raw_buf)
                scan_texts(raw_only_texts(win, raw_at) if track_bare else window_texts(win, raw_at, facts))
            if track_bare and len(bare_buf) > bare_searched and name not in self.hits:
                scan_texts(bare_texts(bytes(bare_buf)))
            for st in raw_streams + bare_streams + ascii_raw_streams + ascii_bare_streams:
                if name in self.hits:
                    return
                st.feed(b"", True)
        finally:
            close = getattr(pieces, "close", None)
            if close:
                close()

    def form(self, name, form):
        self.stop()
        rows = self.hashed
        if self.tagged:
            found, over = scan_spans(form, self.tagged)
            if found:
                self.hits.add(name)
                return
            rows += over
        if not rows:
            return
        if len(form) * len(rows) >= SEARCH_CHILD_WORK and rows_work(form, rows) >= SEARCH_CHILD_WORK:
            if searched_once([(form, rows)])[0]:
                self.hits.add(name)
            return
        self.asks.append((name, form, rows))
        self.size += sys.getsizeof(form)
        if self.size >= LOGIN_BATCH:
            self.flush()

    def flush(self):
        """Search the short forms that wait: `hits` is whole for the files given so far."""
        asks = [(name, form, rows) for name, form, rows in self.asks if name not in self.hits]
        self.asks, self.size = [], 0
        if not asks:
            return
        self.stop()
        if sum(rows_work(form, rows) for _, form, rows in asks) >= SEARCH_CHILD_WORK:
            found = searched_once([(form, rows) for _, form, rows in asks])
        else:
            found = [secret_spans_here(form, rows) for _, form, rows in asks]
        self.hits.update(name for (name, _, _), spans in zip(asks, found) if spans)


def bytes_hold_login(pieces, facts, key=None):
    """secret_hit(*bytes_texts(data)) of one file whose bytes `pieces` gives in pieces, a window at a time, with the
    facts of all its bytes (BytesFacts.done): LoginSearch of one file."""
    search = LoginSearch(key)
    search.file(0, pieces, facts)
    search.flush()
    return 0 in search.hits


# A helper's usage report, searched run by run (runs_hold_login). Each helper sends one every 30 seconds: the totals of
# its newest sessions (usage.BY_SESSION, 500 at most), 70,000 to 95,000 characters of JSON on the owner's hub on 18
# November 2026, which differ from the helper's report before in a few runs: the numbers of the sessions that spent
# since, the times of its readings and the use of its windows. A cache of whole texts never has such a text, so each
# report was searched in full: 0.28 to 0.53 s of the processor for 160 logins, for each of 8 helpers every 30 s. That
# search runs before the route takes LOCK, but it holds Python's interpreter lock, and a thread that holds LOCK
# meanwhile waits for the interpreter lock at each read of the records (300 reads: 2 ms alone, 0.19 s beside one
# search). So the tick, a state read's moment and the routes' writes held LOCK for 0.25 to 1.5 s, about three times a
# minute, and the calls of the hub waited for them. The search reads each run of a text on its own (find_secret_spans),
# so a cache of runs gives the same answer, and the next report searches only its new runs: 2 to 6 ms in place of 0.28
# to 0.53 s. The reports of the 8 helpers held 4,800 different runs of 8 characters or more, about 1 MB in the cache. A
# report whose runs are all new (the first one after a start, or each one when the runs of all the helpers' reports are
# more than the cache keeps: some 3,500 for a full report of 500 sessions, so about 18 such helpers, or 11 on a hub of
# 1 GB) costs about as much as the search of the whole text did; one of only short runs that are all different (numbers
# that change each time), against many long logins and one short login or one with no length, costs up to about 4 times
# as much, because each new run starts the hashes of every login (secret_spans_each).
REPORT_RUNS_KEPT = 65536
REPORT_RUNS_BYTES = SCRUB_SPANS_BYTES // 8
_report_spans = SpanCache(REPORT_RUNS_KEPT, REPORT_RUNS_BYTES, SPAN_ENTRY_BYTES)


def runs_hold_login(text):
    """secret_hit(text), with each run of each form of the text searched through a cache of runs (_report_spans): for a
    long text that comes again and again with most of its runs the same, as a helper's usage report does. The answer is
    secret_hit's. Each form that secret_hit reads (the text, its skeleton, its JSON-decoded form and that form's
    skeleton) is made of the whole text, as there, and only then cut into its runs (long_runs): a skeleton can join two
    runs. find_secret_spans finds a login only inside one run, whatever stands around that run. A run of fewer than
    SECRET_TEXT_LEAST characters holds no login that the hub registers (LOGIN_LEAST), and the cache does not search
    it, so a key with a shorter row goes to secret_hit."""
    text = str(text or "")
    key = secret_key()
    if not key or len(text) < SECRET_TEXT_LEAST:
        return False
    least = max(1, min(run_least(n) for _, _, n in key))
    if least < SECRET_TEXT_LEAST:
        return secret_hit(text)
    forms = hit_forms(text)
    runs, seen = long_runs(least), set()
    for form in forms:
        for run in runs.findall(form):
            if run not in seen:
                seen.add(run)
                if _report_spans(run, key):
                    return True
    return False


def holds_value(text, rows):
    """True when text holds a value whose fingerprint is one of rows, (salt, hash, len) each, as secret_hit searches the
    registered ones, its skeleton included. rows: the fingerprints of a list that the hub has not registered yet (POST
    /ui/secrets/import), so that one entry's value never goes on in another entry's title, not even into the record of
    the command."""
    rows, text = tuple(rows), str(text or "")
    if not rows or len(text) < SECRET_TEXT_LEAST:
        return False
    if find_secret_spans(text, rows):
        return True
    bare = login_skeleton(text)
    return bare is not text and bool(find_secret_spans(bare, rows))


def guard(agent, *texts):
    if secret_hit(*texts):
        log(agent, "BLOCKED a message that contained a login")
        raise ToolError("Blocked: this text contains a login. Never pass a login as text. "
                        "Pass its name in the vault, or a sealed handover id.")


MASK = "[Registered login removed]"
# What a mask takes around a login (mask_secrets): no whitespace, and no double quote that a backslash does not
# escape; a backslash and the character after it are one, as a JSON string has them.
MASK_PIECE = re.compile(r'(?:[^\s"\\]|\\\S?)+')


def _mask_spans(text):
    """Merged [start, end] intervals of `text` expanded to MASK_PIECE boundaries for every span from secret_spans."""
    merged, spans = [], secret_spans(text)
    pieces = [m.span() for m in MASK_PIECE.finditer(text)] if spans else []
    at = 0
    for start, end in spans:
        while at < len(pieces) and pieces[at][1] < start:      # out from the login's first character: to the start
            at += 1                                             # of the piece that holds the character before it
        if at < len(pieces) and pieces[at][0] < start:
            start = pieces[at][0]
        after = at                                              # and out from its last: to the end of the piece that
        while after < len(pieces) and pieces[after][1] <= end:  # holds the character after it
            after += 1
        if after < len(pieces) and pieces[after][0] <= end:
            end = pieces[after][1]
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


def mask_secrets(text):
    """Replace each registered login in a text. It is never weaker than secret_hit, which is what guard refuses with.

    It used to be. secret_hit reads a text twice -- as it stands and with the JSON string escapes undone -- because a
    login can arrive inside JSON; secret_spans reads it once, so a login written `p\\"assw0rd` was refused at the
    write and carried through every render. Every tool that answers with json.dumps is that shape (message_agent,
    sign_in, call_api), and a password with a quote, a backslash or an accent in it is ordinary.

    Finding the escaped span and mapping it back is not the fix: json_plain changes the length of the text, so the
    offsets do not line up. So where the hub cannot say *where* the login is but still sees that one is there, it
    says the whole text is gone, exactly as scrub does. That also makes this the self-checking gate: anything a
    later secret_spans cannot place is masked whole rather than let out.

    A mask takes the characters around a login out to the whitespace or the unescaped double quote before and after
    it (MASK_PIECE). The masked text is often kept, and a login that is registered later and overlaps the masked one
    lies in the same run, because a login holds no whitespace (SECRET_RUN): with only the first login's characters
    masked, the rest of the later one stayed in the kept text for good, and a later search finds a login only whole.
    So the characters glued to a login go with it: "TOKEN=" before it, a "." after it, all of a database address that
    holds a password. An unescaped double quote stops the mask because it ends a JSON string, which a later login
    cannot go on past: a JSON text keeps its quotes and stays JSON, and an API's answer in JSON with a login in one of
    its values is not held back whole (call_api). An escaped one (a backslash and a quote) is in the string, so the
    mask goes on past it and takes the pair whole: a login that holds a quote is in the text only in that escaped form,
    and a mask that stopped at its quote left half of it. A later login that holds a quote itself, in a text that is
    not JSON, can keep its part across that quote."""
    text = str(text or "")
    merged = _mask_spans(text)
    out, last = [], 0
    for start, end in merged:
        out += [text[last:start], MASK]
        last = end
    said = "".join(out) + text[last:]
    # Only where secret_hit looks further than secret_spans did: in a text that has a backslash in it (json_plain
    # undoes JSON string escapes and nothing else), and in a text whose skeleton is not the text (an invisible or a
    # control character that the strip keeps can split a login: hidden.skeleton). Masking adds neither, so this is the
    # same guarantee at no cost to the ordinary render: nothing this lets out is something secret_hit still sees.
    # A caller that can say more than one mask about such a text compares the answer with MASK: request_done does,
    # because "the hub held the body back: it had a registered login" tells an agent why its body is gone.
    further = "\\" in text or login_skeleton(text) is not text
    return MASK if further and secret_hit(said) else said


def hidden_counted(text, where):
    """(the text without its hidden characters, characters removed, tag characters among them, the failure's log line
    or ""): hidden_stripped's own step, for a caller that adds up several texts (t_read_messages). A failure of the
    strip withholds the text. The diagnostic recorder does not commit the caller's transaction."""
    try:
        clean, removed, tags = hidden.strip_hidden(str(text or ""))
        if not isinstance(clean, str) or type(removed) is not int or type(tags) is not int or not 0 <= tags <= removed:
            raise ValueError("invalid hidden-character filter result")
    except Exception as e:
        diagnostics.record("hub")
        return hidden.WITHHELD, 0, 0, f"the hidden-character strip failed at {where}: {type(e).__name__}"
    return clean, removed, tags, ""


def hidden_checked(text, where, told=True):
    """(clean text, log line, filter fault) for an exit of the hub: a tool's answer and a
    start text (told: one line at the end says how many were removed), and outbound text (not told). It runs BEFORE
    mask_secrets and guard: a zero-width character inside a login hides the login from them. Stored text is never
    changed: a caller cleans only what leaves. The log line keeps the count and the place, never the removed
    characters. A failure gives a refusal and a log line. The caller can log it outside admit_task's transaction."""
    clean, removed, tags, failed = hidden_counted(text, where)
    if failed:
        return clean, failed, True
    if not removed:
        return clean, "", False
    if told:
        clean = clean.rstrip("\n") + "\n\n" + hidden.count_line(removed, tags) + ("\n" if clean.endswith("\n") else "")
    return clean, f"{where}: removed {removed} hidden characters (tag characters: {tags})", False


def hidden_stripped(text, where, told=True):
    clean, line, _ = hidden_checked(text, where, told)
    return clean, line


def hidden_gone(text, agent, where, told=True):
    """hidden_stripped, with its line in the hub's log. Outside a transaction only: log() commits."""
    clean, said, fault = hidden_checked(text, where, told)
    if said:
        log(agent, said)
    if not told and fault:
        raise ToolError(hidden.WITHHELD)
    return clean


def scrub(value):
    """Mask old text too: a login can be registered after the text was stored.

    The registered logins are read once for the whole value, and not once for each text in it. Each text still goes
    through secret_hit, and secret_key gives it the logins that this scrub read (SCRUB). Only this thread sees them, and
    only until this scrub ends. The state that the Mac app reads every 3 seconds holds some 9,000 texts. In a copy of
    the first fleet's database (its row counts and text sizes, with made-up words), their 9,000 reads of the logins
    were 60% of the time of one read of the state, and 9,000 takes of the hub's lock (10 November 2026)."""
    if getattr(SCRUB, "key", None) is not None:         # a scrub of this thread is under way: the value is part of it
        return scrubbed(value)
    try:
        SCRUB.key = secret_key()
        return scrubbed(value)
    finally:
        SCRUB.key = None


@contextlib.contextmanager
def logins_held(key):
    """The registered logins that this thread's masks read (secret_key) while the block runs: `key`, which the caller
    read under LOCK, as scrub() holds its own (SCRUB). A read masks its messages after the lock that marks them read
    (t_read_messages, conversation_read), and each mask read the logins again, which took the lock again, once for
    each line of a message with a JSON line: TeamLock raises Left at such a take for an agent that left meanwhile, so
    a rename or a delete during the masks lost messages that were already marked read. Only this thread sees them,
    until the block ends; a block inside another gives the outer one's back."""
    held = getattr(SCRUB, "key", None)
    SCRUB.key = key
    try:
        yield
    finally:
        SCRUB.key = held


def scrubbed(value):
    """scrub() of one value, inside the scrub that read the logins. A text first: a text is never a dict or a list,
    and the state holds more texts than dicts and lists together."""
    if isinstance(value, str):
        return MASK if secret_hit(value) else value
    if isinstance(value, dict):
        return {key: scrubbed(item) for key, item in value.items()}
    if isinstance(value, list):
        return [scrubbed(item) for item in value]
    return value


def cut_whole(text, most, keep=0):
    """The first `most` characters of a text that is kept or shown before a later scrub reads it, with no login cut in
    two. scrub finds a login only whole, and a login can be registered after its text was cut: a part of one in a
    name, a title or a stored row stays there. A login holds no whitespace (SECRET_RUN) and has at least LOGIN_LEAST
    characters, so a cut that falls in a run of characters that long goes back to where the run starts, and drops the
    whitespace before it. A cut between two runs, or in a shorter run, stays where it was: a text with no such run
    across the cut is cut exactly as before.

    keep: such a run that ends within `keep` characters after the cut is kept whole instead (request_done: a
    service's answer in compact JSON is one run, and going back would keep none of it)."""
    if len(text) <= most:
        return text
    if most <= 0:
        return ""
    after = SECRET_RUN.match(text, most, most + max(LOGIN_LEAST, keep + 1))   # the run from the cut on, as far as
    before = SECRET_RUN.match(text[most - 1::-1]) if after else None            # it counts, and back from the cut
    if before is None or before.end() + after.end() - most < LOGIN_LEAST:
        return text[:most]
    if after.end() <= most + keep:
        return text[:after.end()]
    return text[:most - before.end()].rstrip()


FINAL_RUN = re.compile(r"\S*\Z")


def final_dots_off(words):
    """Words without their final dots, as a name that the hub makes of them ends (duty_name, looks_after_text), the
    same as words.rstrip(".") except where a login can end in those dots that the search would not find without them.
    The search finds a login whose last DROPPED_DOTS dots or fewer are gone, so a run of LOGIN_LEAST or more
    characters that ends in more dots than that keeps them all, and a login that ends there stays whole. A run of
    dots alone loses them: nothing of it is left to show."""
    bare = words.rstrip(".")
    dots, run = len(words) - len(bare), len(FINAL_RUN.search(words).group(0))
    return words if dots > DROPPED_DOTS and run >= LOGIN_LEAST and run > dots else bare


def cut_name(name, most, dots=""):
    """cut_whole of a name that dropped the final `dots` of its words (duty_name_dots): a name that fits stays whole,
    and the cut of a longer one reads its last run with those dots, so that it does not cut a login that ends in them
    in two."""
    return name if len(name) <= most else cut_whole(name + dots, most)


def without_last_run(text):
    """A text that another program cut at its end, where it could cut a login in two: without the run of characters
    that it ends in, whatever its length, and the whitespace before that run. cut_whole sees the run on both sides of
    its own cut; at a cut made before the text came, only one side is left. history_recut does the same for a row that
    an older release cut."""
    run = SECRET_RUN.match(text[::-1])
    return (text[:len(text) - run.end()] if run else text).rstrip()


MASK_PAST_CUT = 65536       # characters after a cut that masked_cut masks too


def report_text(value, most):
    """A helper's report in one line, at most `most` characters, cut where no login can be cut in two. The helper cuts a
    vault's refusal at this same limit before it sends it (Helper.deposit, Helper.withdraw): a report that arrives at
    `most` characters loses the run that it ends in (without_last_run)."""
    raw = str(value or "")
    text = " ".join(CONTROL.sub(" ", raw).split())
    return without_last_run(text) if len(raw) == most else cut_whole(text, most)


HARD_SEP = frozenset(" \t\r\n")     # characters neither login_skeleton nor json_plain ever removes


def _straddle_token(window, most):
    """The [ \t\r\n]-delimited span (hs, he) straddling `most` in `window`, or None if `most` lies on a hard separator."""
    if not (0 < most < len(window)) or window[most - 1] in HARD_SEP or window[most] in HARD_SEP:
        return None
    hs = most - 1
    while hs > 0 and window[hs - 1] not in HARD_SEP:
        hs -= 1
    he = most + 1
    while he < len(window) and window[he] not in HARD_SEP:
        he += 1
    return hs, he


def _render_slice(window, merged, hs, he):
    """`window[hs:he]` with any intervals of `merged` overlapping it replaced by MASK."""
    out, last = [], hs
    for s, e in merged:
        if e <= hs:
            continue
        if s >= he:
            break
        if s > last:
            out.append(window[last:s])
        out.append(MASK)
        last = min(he, max(last, e))
    if last < he:
        out.append(window[last:he])
    return "".join(out)


def _merge_span(merged, span):
    merged.append([span[0], span[1]])
    merged.sort()
    collapsed = []
    for s, e in merged:
        if collapsed and s <= collapsed[-1][1]:
            collapsed[-1][1] = max(collapsed[-1][1], e)
        else:
            collapsed.append([s, e])
    return collapsed


def masked_cut(text, most):
    """The first `most` characters of a text that is shown at once and never kept, masked before the cut: a registered
    login that lies across the cut is masked whole when it ends within MASK_PAST_CUT characters after it, and characters
    originating at or past offset `most` are never pulled into the result if masking earlier text shrinks the prefix
    (MUST-4 / MUST-R2-3 / CEX-10)."""
    text = str(text or "")
    if len(text) <= most:
        return mask_secrets(text)
    if most <= 0:
        return ""
    window = text[:most + MASK_PAST_CUT]
    merged = _mask_spans(window)
    # Catch an escaped or invisible-split secret in the MASK_PIECE run straddling `most`.
    straddle = next((m.span() for m in MASK_PIECE.finditer(window) if m.start() < most < m.end()), None)
    if straddle and not any(s <= straddle[0] and e >= straddle[1] for s, e in merged):
        piece = window[straddle[0]:straddle[1]]
        if ("\\" in piece or login_skeleton(piece) is not piece) and secret_hit(piece):
            merged = _merge_span(merged, straddle)
    # Also catch secrets straddling `most` across \x0b/\x0c/\x1c-\x1f/\x85 or unescaped quotes within [ \t\r\n].
    tok = _straddle_token(window, most)
    if tok and not any(s <= tok[0] and e >= tok[1] for s, e in merged):
        raw_tok = window[tok[0]:tok[1]]
        if "\\" in raw_tok or login_skeleton(raw_tok) is not raw_tok:
            masked_tok = _render_slice(window, merged, tok[0], tok[1])
            if secret_hit(masked_tok):
                merged = _merge_span(merged, tok)
    out, last = [], 0
    for start, end in merged:
        if start >= most:
            break
        out += [window[last:start], MASK]
        last = end
        if end >= most:
            break
    if last < most:
        out.append(window[last:most])
    said = "".join(out)
    prefix = window[:most]
    if ("\\" in prefix or login_skeleton(prefix) is not prefix) and secret_hit(said):
        return MASK[:most]
    return said[:most]


