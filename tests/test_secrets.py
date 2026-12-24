"""Registered-login detection with punctuation. Hub database only; no network, no fleet."""
import base64
import hashlib
import json
import os
import random
import re
import signal
import sqlite3
import string
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import uuid
from unittest.mock import patch

import hidden
import hub
import vault


def register(secret, salt="s1", known_length=True):
    hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
            ("practice", salt, hashlib.sha256((salt + secret).encode()).hexdigest(),
             len(secret) if known_length else None, ""))


class Secrets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fleet-secrets-")
        hub.DB = sqlite3.connect(self.tmp.name + "/t.db", check_same_thread=False)
        hub.DB.row_factory = sqlite3.Row
        hub.DB.executescript(hub.SCHEMA)
        hub.migrate()

    def tearDown(self):
        hub.DB.close()
        self.tmp.cleanup()

    def test_no_registered_login_means_no_hit(self):
        self.assertFalse(hub.secret_hit("Pr4ct!ce-Login#2026"))
        self.assertEqual(hub.secret_spans("Pr4ct!ce-Login#2026"), [])

    def test_punctuated_login_is_found_alone_and_glued(self):
        register("Pr4ct!ce-Login#2026")
        self.assertTrue(hub.secret_hit("the password is Pr4ct!ce-Login#2026 today"))
        self.assertTrue(hub.secret_hit("xxPr4ct!ce-Login#2026yy"))
        self.assertTrue(hub.secret_hit("line one\n(Pr4ct!ce-Login#2026),"))

    def test_login_split_by_whitespace_is_not_a_match(self):
        register("Pr4ct!ce-Login#2026")
        self.assertFalse(hub.secret_hit("Pr4ct!ce-Login #2026"))

    def test_json_escaped_login_is_found(self):
        register('ab"cd!efgh\\12')
        text = json.dumps({"args": 'use ab"cd!efgh\\12 here'})
        self.assertNotIn('ab"cd!efgh\\12', text)
        self.assertTrue(hub.secret_hit(text))
        # CEX-07 (Z3 INV-07A/B): control/invisible inside a JSON escape must be caught by hit_forms & runs_hold_login
        register("hunter2hunter2", "cex07")
        evade = "h\\u\x000075nter2hunter2"
        self.assertTrue(hub.secret_hit(evade))
        self.assertTrue(hub.runs_hold_login(evade))
        self.assertEqual(hub.mask_secrets(evade), hub.MASK)
        # CEX-08: JSON \b escape decodes to U+0008 (stripped by login_skeleton) and must be caught
        register("1234567890123456", "cex08")
        self.assertTrue(hub.secret_hit(r"1234\b567890123456"))
        self.assertEqual(hub.mask_secrets(r"1234\b567890123456"), hub.MASK)
        # CEX-09: mask_words must check login_skeleton just like mask_secrets
        self.assertEqual(hub.mask_words("1234\x07567890123456"), hub.MASK)
        # CEX-10: masked_cut must still mask when len(text) <= most
        short = "key=1234567890123456"
        self.assertNotIn("1234567890123456", hub.masked_cut(short, 100))
        self.assertIn(hub.MASK, hub.masked_cut(short, 100))
        # CEX-19: NUL or invisible padding > bytes_overlap across a 256 KiB window boundary must still be caught
        pad_len = hub.BYTES_OVERLAP + 1000
        prefix = b"a" * (hub.BYTES_WINDOW - 8)
        for pad_bytes in (b"\x00" * pad_len, "\u200b".encode("utf-8") * pad_len):
            data = prefix + b"12345678" + pad_bytes + b"90123456" + b"z" * 100
            pieces = [data[i:i + 65536] for i in range(0, len(data), 65536)]
            facts = hub.BytesFacts().update(data).done()
            self.assertTrue(hub.bytes_hold_login(pieces, facts), len(pad_bytes))
        # Non-UTF-8 binary/cp1252 file with NUL padding > bytes_overlap across window boundary
        non_utf8 = b"\xff" + prefix + b"12345678" + (b"\x00" * pad_len) + b"90123456" + b"z" * 100
        pieces2 = [non_utf8[i:i + 65536] for i in range(0, len(non_utf8), 65536)]
        self.assertTrue(hub.bytes_hold_login(pieces2, hub.BytesFacts().update(non_utf8).done()))

    def test_spans_give_exact_positions_for_masking(self):
        register("Pr4ct!ce-Login#2026")
        text = "a Pr4ct!ce-Login#2026 b xPr4ct!ce-Login#2026"
        spans = hub.secret_spans(text)
        self.assertEqual([text[s:e] for s, e in spans], ["Pr4ct!ce-Login#2026"] * 2)

    def test_masking_covers_punctuated_logins(self):
        register("Pr4ct!ce-Login#2026")
        self.assertEqual(hub.mask_secrets("use Pr4ct!ce-Login#2026, then xPr4ct!ce-Login#2026."),
                         f"use {hub.MASK} then {hub.MASK}")
        self.assertEqual(hub.mask_secrets("Pr4ct!ce-Login #2026"), "Pr4ct!ce-Login #2026")

    def test_a_mask_takes_the_run_so_a_later_login_that_overlaps_keeps_no_part(self):
        """A masked text is often kept. A login registered later that overlaps one masked at the write lies in the
        same run of characters, because no login holds whitespace: when only the first login's characters were
        masked, the rest of the later one stayed in the kept text, and a search finds a login only whole. So a mask
        takes the characters glued to a login, out to the whitespace or the double quote on each side. A double quote
        ends a JSON string, so a JSON text with a login in a value stays JSON."""
        early, later = "Ear1y-Login#77", "postgres://shop:Ear1y-Login#77@db.example:5432/shop"
        register(early, "s1")
        kept = hub.mask_secrets(f"connect with {later} now, then TOKEN={early}. Done")
        self.assertEqual(kept, f"connect with {hub.MASK} now, then {hub.MASK} Done")
        register(later, "s2")
        for part in ("postgres", "shop:", "@db.example", "5432", "TOKEN"):
            self.assertNotIn(part, kept)
        self.assertEqual(hub.mask_secrets(kept), kept)
        self.assertEqual(hub.mask_secrets(f"a\t{early}\nb {early}{early} c"), f"a\t{hub.MASK}\nb {hub.MASK} c")
        for answer in (json.dumps({"token": early, "n": 1}), json.dumps({"token": early, "n": 1}, separators=(",", ":")),
                       json.dumps({"db": later, "ids": [early, "x"]})):
            with self.subTest(answer=answer):
                masked = hub.mask_secrets(answer)
                self.assertNotIn(early[:6], masked)
                self.assertIn(hub.MASK, next(iter(json.loads(masked).values())))         # still JSON
        self.assertEqual(hub.mask_secrets(f'say "{early}". "x{early}y" then'), f'say "{hub.MASK}". "{hub.MASK}" then')
        self.assertEqual(hub.mask_secrets(f'a"{early}"b c'), f'a"{hub.MASK}"b c')
        register('"Qz7$efgh-Login', "s3")                     # a login that starts with a quote: its edge is in it
        self.assertEqual(hub.mask_secrets('x Q"Qz7$efgh-Login z'), f"x {hub.MASK} z")
        # An escaped quote is in a JSON string: the mask goes on past it and takes the backslash with it. A login
        # that holds a quote is there only escaped, and a mask that stopped at its quote left half of it.
        register('ZQ9#"WV7XY', "s4")
        register("ZQ5#WV7XYZ.", "s5")
        for value in ('"  x=ZQ9#"WV7XY=\nZQ5#WV7XYZ.\\', f'curl -H "Authorization: Bearer {early}" https://x',
                      f'export TOKEN="{early}"'):
            for answer in (json.dumps({"k": value, "n": 108}), json.dumps({"k": value}, separators=(",", ":"))):
                with self.subTest(answer=answer):
                    masked = hub.mask_secrets(answer)
                    self.assertTrue(hub.MASK in json.loads(masked)["k"])               # still JSON
                    for part in ("ZQ9", "WV7XY", early[:6]):
                        self.assertNotIn(part, masked)
        for text in ("no login here, at all.", "tabs\tand\nlines, \"quoted\" words", '{"a": "b", "c": [1, 2]}',
                     'a \\"escaped\\" one, ' + "x" * 300, "Ear1y-Login#7 and Ear1y-Login#78 are not it"):
            with self.subTest(text=text):
                self.assertEqual((hub.mask_secrets(text), hub.scrub(text)), (text, text))     # the same bytes

    def test_a_login_whose_final_dots_a_name_dropped_is_found(self):
        """A duty's name is its first sentence without the final dot, and a profile's "Responsible for" line ends
        without one: a login that ends in a dot there is kept and shown without it. The search finds a login whose
        last DROPPED_DOTS dots or fewer are gone, where the rest has LOGIN_LEAST characters or more and ends its run or
        comes before a character that is not a letter or a digit, as each place that sets a name in a line has it."""
        login = "Pr4ct!ce-Login#2026."
        register(login)
        bare = login[:-1]
        closers = ")" * 8                                       # the most closing characters after a rest: DOTS_TAIL
        for text in (bare, f"R-3 ({bare}) is open", f"Duties: {bare}, Answer refunds", f"R-3 {bare}: a case",
                     f"looks after: {bare}. Duties: none", f"x{bare}\n", f"{bare}_", f"({bare}{closers}",
                     f"the key {login} as it is"):
            with self.subTest(text=text):
                self.assertTrue(hub.secret_hit(text))
                self.assertNotIn(bare[:8], hub.mask_secrets(text))
        self.assertEqual([(s, e) for s, e in hub.secret_spans(f"R-3 ({bare}) is open")], [(5, 5 + len(bare))])
        self.assertEqual(hub.secret_spans(f"the key {login} as it is"), [(8, 8 + len(login))])     # whole: one span
        for text in (f"{bare}x is not it", f"{bare}9", f"{bare[:-1]}", f"{bare}é", f"{bare}_x", f"{bare}-tail",
                     f"({bare}{closers})"):
            with self.subTest(text=text):
                self.assertFalse(hub.secret_hit(text))          # a letter or a digit after it in its run: another word
        register("Ab3$efgh...", "s2")                           # three dots dropped: found; four: the name keeps them
        self.assertTrue(hub.secret_hit("R-4 (Ab3$efgh)"))
        register("Zz9$efgh....", "s3")
        self.assertFalse(hub.secret_hit("R-5 (Zz9$efgh)"))
        self.assertTrue(hub.secret_hit("R-5 (Zz9$efgh....)"))
        register("Qw7$efg.", "s4")                              # a rest of 7 is not looked for: a word as often as not
        register("admin...", "s5")
        register("Rt5$efg...", "s6")
        self.assertFalse(hub.secret_hit("R-6 (Qw7$efg) is open"))
        self.assertFalse(hub.secret_hit("R-7 (Rt5$efg) is open"))
        self.assertEqual(hub.mask_secrets("Ask the admin, then retry."), "Ask the admin, then retry.")
        self.assertEqual(hub.final_dots_off("Watch Zz9$efgh...."), "Watch Zz9$efgh....")
        self.assertEqual(hub.final_dots_off("Watch Ab3$efgh..."), "Watch Ab3$efgh")
        self.assertEqual(hub.final_dots_off("Watch abcd...."), "Watch abcd....")     # a run of 8 can hold a login
        self.assertEqual(hub.final_dots_off("Watch abc...."), "Watch abc")           # a run of 7 cannot
        self.assertEqual(hub.final_dots_off("Watch ........"), "Watch ")             # dots alone: nothing to show

    def test_a_lone_surrogate_is_in_no_login(self):
        """A JSON field can bring a lone surrogate, which no login holds: the search reads past it, where it used to
        stop with an exception on it."""
        register("Ab3$efgh-Login.", "s1")
        register("Ab3$efgh-Logins.", "s2")      # 16: a run of 15 is read only for its rest, which holds the surrogate
        for text in ("\ud800" + "a" * 14, "x \ud800Ab3$efgh-Logix y", "\ud800" * 20, "x \ud800b3$efgh-Logins y"):
            with self.subTest(text=repr(text)):
                self.assertFalse(hub.secret_hit(text))
        for text in ("\ud800 (Ab3$efgh-Login) \ud800", "x \ud800Ab3$efgh-Login y"):
            with self.subTest(text=repr(text)):
                self.assertTrue(hub.secret_hit(text))

    def test_a_rest_at_the_end_of_a_line_in_json_is_found(self):
        """A JSON text writes a line break or a tab inside a string as two characters of the run (\\n, \\r, \\t), and
        json_plain leaves them as they are: a name at the end of a line of a start text, a team line or a tool's answer
        in JSON ends there, as at the end of a run, and is masked inside its value."""
        register("Zq9$Wv7xy.")
        name = "Rotate Zq9$Wv7xy"
        for text in (json.dumps({"text": f"Your duty R-3: {name}\nWatch it"}), json.dumps({"t": f"{name}\tWatch it"}),
                     json.dumps({"start": f"leo: looks after: {name}\nmia: none"}),
                     json.dumps({"t": f"R-3 ({name}),\r\nnext"}, separators=(",", ":"))):
            with self.subTest(text=text):
                self.assertTrue(hub.secret_hit(text))
                masked = hub.mask_secrets(text)
                self.assertNotIn("Zq9$", masked)
                self.assertIn(hub.MASK, next(iter(json.loads(masked).values())))            # still JSON
        self.assertFalse(hub.secret_hit(json.dumps({"t": f"{name}x\nWatch it"})))           # another word

    def test_a_json_escaped_login_whose_final_dot_was_dropped_is_found(self):
        """secret_hit also reads a text with its JSON string escapes undone (json_plain), and that reading finds a
        login whose final dots a name dropped too: a tool's answer in JSON carries a duty's name that way."""
        login = 'ab"cd!efgh\\12.'
        register(login)
        text = json.dumps({"title": 'R-3 (ab"cd!efgh\\12)', "n": 1})
        self.assertNotIn(login[:-1], text)
        self.assertTrue(hub.secret_hit(text))
        self.assertEqual(hub.mask_secrets(text), hub.MASK)
        self.assertEqual(hub.scrub({"answer": text}), {"answer": hub.MASK})

    def test_only_the_runs_that_can_hold_a_login_are_read(self):
        """The search reads only the runs of at least the length of the shortest login of the key, less the dots
        that a name may drop down to a rest of LOGIN_LEAST: one search of the whole text finds them. A state read held
        178,399 runs, and 2,922 of them were long enough for the live fleet's shortest login, of 30 characters (11
        November 2026). A rest is looked for only in a run that a name can make, of DOTS_RUN_MOST characters at most:
        a long run full of punctuation would cost three hashes a character for each login."""
        asked = []
        real = hub.long_runs
        def recorded(least):
            asked.append(least)
            return real(least)
        login30, login8 = "Pr4ct!ce-Login#2026-abcdefghi.", "Ab3$efgh"
        self.assertEqual((len(login30), len(login8)), (30, 8))
        register(login30, "s1")
        hub.long_runs = recorded
        self.addCleanup(setattr, hub, "long_runs", real)
        self.assertTrue(hub.secret_hit(f"short words and then {login30} here"))
        self.assertEqual(asked, [30 - hub.DROPPED_DOTS])
        self.assertTrue(hub.secret_hit("R-1 (" + "x" * 225 + login30[:-1] + ")"))         # a run of 256
        self.assertFalse(hub.secret_hit("R-1 (" + "x" * 226 + login30[:-1] + ")"))        # of 257
        self.assertTrue(hub.secret_hit("R-1 (" + "x" * 300 + login30 + ")"))             # whole: any run
        register(login8, "s2")
        self.assertTrue(hub.secret_hit(f"short words and then {login8} here"))
        self.assertEqual(asked[-1], 8)
        register("Legacy12345", "s3", known_length=False)
        self.assertTrue(hub.secret_hit("token Legacy12345 here"))
        self.assertEqual(hub.SECRET_TEXT_LEAST, hub.LOGIN_LEAST)
        self.assertGreaterEqual(hub.DOTS_RUN_MOST, max(hub.LOOKS_AFTER_MAX, hub.DUTY_NAME_MAX) + 8)

    def test_legacy_rows_without_length_match_whole_tokens(self):
        register("Legacy12345", known_length=False)
        self.assertTrue(hub.secret_hit("token Legacy12345 here"))
        self.assertFalse(hub.secret_hit("token xLegacy12345x here"))

    def test_a_new_registration_is_not_hidden_by_the_cache(self):
        text = "deploy with Ch@nge-Me-2026! now"
        self.assertFalse(hub.secret_hit(text))
        register("Ch@nge-Me-2026!", salt="s2")
        self.assertTrue(hub.secret_hit(text))

    def long_text(self, marker=""):
        """Rows with a login, a login whose last dots a name dropped and a row with no length, and a text whose search
        is long (one run of 40,000 characters) with them in it, beside split surrogate pairs and a lone surrogate."""
        register("Pr4ct!ce-Login#2026...", "s1")
        register("tokenABCDEFGH12345", "s2", known_length=False)
        register("Zz9$long-secret-value", "s3")
        pair = chr(0xD83D) + chr(0xDE00)        # a pair of surrogates as two characters: JSON made one of them
        text = (pair * 25 + marker + "x" * 40000 + " see Pr4ct!ce-Login#2026 and tokenABCDEFGH12345 \ud800 x "
                "Zz9$long-secret-value. done")
        key = hub.secret_key()
        self.assertGreaterEqual(hub.search_work(text, key), hub.SEARCH_CHILD_WORK)
        return text, key

    def test_a_long_search_runs_in_a_child_process_with_the_same_spans(self):
        """The search hashes each window of each run for each login, in pure Python, and holds Python's interpreter
        lock while it runs: on 20 November 2026 the 5.7 MB of one delivery's files took about 4 minutes, and every
        call of the hub ran about 100 times slower meanwhile. A text whose search is long (search_work) is searched in
        a child process, with the search that this process runs, and gives the same spans: a login whole, one whose
        last dots a name dropped, a row with no length, after pairs of surrogates (JSON would have made one character
        of each pair and moved every span after them) and with a lone one. Its own thread searches nothing. A long
        text with no long run (words) is searched here."""
        text, key = self.long_text()
        key = key + key[:1]                                  # a row twice
        here = hub.secret_spans_here(text, key)
        self.assertEqual(len(here), 3)
        searched = hub.secret_spans_here
        with patch.object(hub, "secret_spans_here", lambda text, key: self.fail("searched here")):
            self.assertEqual(hub.secret_spans_each(text, key), here)
            self.assertTrue(hub.secret_hit(text + " "))
        words = "a few words " * 10000 + "Zz9$long-secret-value"
        with patch.object(hub, "login_search_child", lambda asks: self.fail("a child")):
            self.assertEqual(hub.secret_spans_each(words, key), searched(words, key))

    def test_a_child_that_fails_is_tried_again_then_its_long_text_counts_as_a_login(self):
        """A child that cannot run the search (no Python to start, a fault) is tried once more. When no child finishes
        (two failed, or one passed its time, which is not tried again), each long text of the ask counts as holding
        each login of its ask, and only its short texts are searched here: the search of a long text here would hold
        the interpreter lock for minutes or hours, as on 20 November 2026, and a hub that missed a login would let it
        through. Each row gets the span, so a text stays marked while any of them stays registered: with the first
        row's span alone, its removal let the text pass as clean, also in the cache's file (a review of 21 November
        2026)."""
        text, key = self.long_text()
        here, real, calls, real_here = hub.secret_spans_here(text, key), hub.subprocess.run, [], hub.secret_spans_here

        def once_wrong(*args, **kwargs):
            calls.append(1)
            if len(calls) == 1:
                raise OSError("no child")
            return real(*args, **kwargs)

        with patch.object(hub.subprocess, "run", once_wrong), patch.object(hub.diagnostics, "record") as recorded:
            self.assertEqual(hub.secret_spans_each(text, key), here)
        self.assertEqual((len(calls), recorded.call_count), (2, 1))
        short, rows = "a few words and Zz9$long-secret-value.", tuple(key)
        whole = {row: [(0, len(text))] for row in rows}
        # a search of about a second or less (below SEARCH_LONG_WORK, as this text) runs here when no child finished
        with patch.object(hub.subprocess, "run", side_effect=OSError("no child")), \
                patch.object(hub.diagnostics, "record") as recorded:
            self.assertEqual(hub.searched_once([(text, rows)]), [here])
        self.assertEqual(recorded.call_count, 2)
        long = patch.object(hub, "SEARCH_LONG_WORK", hub.search_work(text, rows))      # and this text counts as long
        with long, patch.object(hub.subprocess, "run", side_effect=OSError("no child")), \
                patch.object(hub.diagnostics, "record") as recorded, \
                patch.object(hub, "secret_spans_here", side_effect=lambda t, k: here if t == text else real_here(t, k)):
            self.assertEqual(hub.searched_once([(text, rows), (short, rows)]), [whole, real_here(short, rows)])
            hub.secret_spans_here.assert_called_once_with(short, rows)        # the long text is not searched here
        self.assertEqual(recorded.call_count, 2)
        calls = []

        def late(args, **kwargs):
            calls.append(1)
            raise subprocess.TimeoutExpired(args, hub.child_seconds([(text, rows)]))

        with long, patch.object(hub.subprocess, "run", late), patch.object(hub.diagnostics, "record") as recorded:
            self.assertEqual(hub.searched_once([(text, rows), (short, rows)]), [whole, real_here(short, rows)])
        self.assertEqual((len(calls), recorded.call_count), (1, 1))
        # and with no program for a child at all, every text is searched here, as before the child
        with patch.object(hub, "LOGIN_SEARCH_PROGRAM", None):
            self.assertEqual(hub.secret_spans_each(text, key), here)

    def test_no_thread_waits_for_the_child_of_another_text(self):
        """A thread that holds the hub's lock and searches a long text never waits for another thread's child: one
        search at a time would hold the lock, and every route, for all of a delivery's search (minutes), and the child
        of a thread without the lock runs at nice 10, behind the hub's own threads. Two asks of the same text and rows
        share one child, as the helper sends its files again after its own time; an ask of the same text for other
        rows takes no answer of theirs (a login registered meanwhile would be missed, and the cache would keep the
        text as searched for it)."""
        first, key = self.long_text("first" + "y" * 20000)
        second, fewer = first.replace("first", "other"), key[:2]
        real, started, release, calls, answers = hub.subprocess.run, threading.Event(), threading.Event(), [], {}

        def slow_first(*args, **kwargs):
            calls.append(kwargs["input"])
            if b"first" in kwargs["input"] and not hub.LOCK._is_owned():
                started.set()
                self.assertTrue(release.wait(60))
            return real(*args, **kwargs)

        def ask(name, text, rows):
            answers.setdefault(name, []).append(hub.secret_spans_each(text, rows))

        def under_lock():
            with hub.LOCK:
                ask("locked", second, key)
                ask("locked", first, key)       # the same text and rows as a child that waits

        with patch.object(hub.subprocess, "run", slow_first):
            threads = [threading.Thread(target=ask, args=("all", first, key)) for _ in range(2)]
            threads.append(threading.Thread(target=ask, args=("fewer", first, fewer)))
            for thread in threads:
                thread.start()
            self.assertTrue(started.wait(60))
            locked = threading.Thread(target=under_lock)
            locked.start()
            locked.join(30)                      # it ends while the first text's children still wait
            self.assertEqual(answers.get("locked"), [hub.secret_spans_here(second, key),
                                                     hub.secret_spans_here(first, key)])
            release.set()
            for thread in threads:
                thread.join(60)
        self.assertEqual(answers["all"], [hub.secret_spans_here(first, key)] * 2)
        self.assertEqual(answers["fewer"], [hub.secret_spans_here(first, fewer)])
        # each child: whether it searched the first text, its nice and its rows. The lock holder's two run at the
        # hub's own priority, which every route then waits for
        heads = [(b"first" in asked, json.loads(asked.split(b"\n", 1)[0])) for asked in calls]
        self.assertEqual(sorted((has, head["nice"], len(head["rows"])) for has, head in heads),
                         [(False, 0, 3), (True, 0, 3), (True, 10, 2), (True, 10, 3)])

    def test_a_long_search_waits_for_a_place_and_a_shorter_one_does_not(self):
        """The children of long searches (SEARCH_LONG_WORK) of threads without the lock run at most one for each
        processor, as each holds its text for up to SEARCH_CHILD_SECONDS; a shorter search takes no place, so that it
        never waits hours behind a delivery's search, and a thread that holds the lock never waits for one (a review of
        21 November 2026)."""
        first, key = self.long_text("first" + "y" * 100000)
        second, short = first.replace("first", "other"), "short " + "z" * 40000 + " Zz9$long-secret-value"
        third = first.replace("first", "third")
        self.assertGreater(hub.search_work(second, key), hub.search_work(short, key))
        self.assertGreaterEqual(hub.search_work(short, key), hub.SEARCH_CHILD_WORK)        # a child, and no place
        real, started, release, calls, answers, places = hub.subprocess.run, threading.Event(), threading.Event(), \
            [], {}, []

        def slow_first(*args, **kwargs):
            calls.append(kwargs["input"])
            if b"first" in kwargs["input"]:
                started.set()
                self.assertTrue(release.wait(60))
            return real(*args, **kwargs)

        class Places(threading.BoundedSemaphore):
            def __enter__(self):
                places.append(1)
                return super().__enter__()

        def ask(name, text):
            answers[name] = hub.secret_spans_each(text, key)

        def under_lock(name, text):
            with hub.LOCK:
                ask(name, text)

        threads = {name: threading.Thread(target=ask, args=(name, text))
                   for name, text in (("first", first), ("second", second), ("short", short))}
        threads["third"] = threading.Thread(target=under_lock, args=("third", third))
        with patch.object(hub.subprocess, "run", slow_first), patch.object(hub, "SEARCH_CHILDREN", Places(1)), \
                patch.object(hub, "SEARCH_LONG_WORK", hub.search_work(second, key)):
            try:
                threads["first"].start()
                self.assertTrue(started.wait(60))
                threads["second"].start()
                threads["short"].start()
                threads["short"].join(30)                   # its answer comes while the one place is taken
                self.assertFalse(threads["short"].is_alive())
                threads["third"].start()
                threads["third"].join(30)                   # and a long one under the lock takes no place
                self.assertFalse(threads["third"].is_alive())
                deadline = time.monotonic() + 30
                while len(places) < 2 and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertEqual((len(places), len(calls)), (2, 3))     # the second long one waits for the place
            finally:
                release.set()
                for thread in threads.values():
                    if thread.is_alive() or thread.ident:
                        thread.join(60)
        self.assertEqual(answers, {name: hub.secret_spans_here(text, key) for name, text in
                                   (("first", first), ("second", second), ("short", short), ("third", third))})

    def test_a_delivery_searches_its_files_together(self):
        """Each file of a delivery alone can be short enough to be searched here, and 100 of them were 100 s of the
        interpreter lock (a review of 20 November 2026). Inside searched_ahead they are searched together, in one
        child, with the forms that secret_hit reads, and each secret_hit of them takes that answer."""
        register("Zz9$long-secret-value", "s3")
        key = hub.secret_key()
        files = [f"file {n} " + "y" * 3000 + (" Zz9$long-secret-value" if n == 7 else "") for n in range(40)]
        self.assertLess(max(hub.search_work(f, key) for f in files), hub.SEARCH_CHILD_WORK)
        self.assertGreaterEqual(sum(hub.search_work(f, key) for f in files), hub.SEARCH_CHILD_WORK)
        children, real = [], hub.login_search_child

        def child(asks):
            children.append(len(asks))
            return real(asks)

        long = "long " + "w" * 200000            # its own search reaches the bound: a child of its own, at its ask
        with patch.object(hub, "login_search_child", child):
            with hub.searched_ahead(files + [long]):
                with patch.object(hub, "secret_spans_here", lambda text, key: self.fail("searched here")):
                    self.assertEqual([hub.secret_hit(f) for f in files + [long]], [n == 7 for n in range(41)])
        self.assertEqual(children, [40, 1])
        # a login registered while the files are checked: each file is searched for it too, and takes no answer of
        # the rows of before, which would keep it in the cache as searched for the new login
        late = [f"late {n} " + "z" * 3000 + (" Qq8#second-secret-value" if n == 3 else "") for n in range(40)]
        with hub.searched_ahead(late):
            register("Qq8#second-secret-value", "s4")
            self.assertEqual([hub.secret_hit(f) for f in late], [n == 3 for n in range(40)])

    def test_two_sends_of_one_delivery_share_one_child(self):
        """A helper sends a delivery's files again after its own 120 s, and again while the delivery waits: each send
        started one more child for all the files, and 4 to 12 of them at once could take a small hub's memory (a review
        of 20 November 2026). Sends of the same files share the first send's child, and each takes its answer."""
        register("Zz9$long-secret-value", "s3")
        files = [f"send {n} " + "y" * 3000 + (" Zz9$long-secret-value" if n == 7 else "") for n in range(40)]
        real, started, release, calls, hits = hub.subprocess.run, threading.Event(), threading.Event(), [], []

        def slow(*args, **kwargs):
            calls.append(1)
            started.set()
            self.assertTrue(release.wait(60))
            return real(*args, **kwargs)

        def send():
            with hub.searched_ahead(files):
                hits.append([hub.secret_hit(f) for f in files])

        with patch.object(hub.subprocess, "run", slow):
            first = threading.Thread(target=send)
            first.start()
            self.assertTrue(started.wait(60))
            second = threading.Thread(target=send)
            second.start()
            second.join(1)                       # it waits for the first send's child
            release.set()
            for thread in (first, second):
                thread.join(60)
        self.assertEqual(hits, [[n == 7 for n in range(40)]] * 2)
        self.assertEqual(len(calls), 1)

    def test_a_search_that_failed_gives_its_waiters_the_answer_of_a_search_here(self):
        """When the child of a shared search fails, the thread that ran it searches here and gives that answer to each
        thread that waited: a waiter that took the failure for no login found would let the login through."""
        text, key = self.long_text()
        here, started, release = hub.secret_spans_here(text, key), threading.Event(), threading.Event()

        def failing(*args, **kwargs):
            started.set()
            self.assertTrue(release.wait(60))
            raise OSError("no child")

        answers = []
        with patch.object(hub.subprocess, "run", failing), patch.object(hub.diagnostics, "record"):
            threads = [threading.Thread(target=lambda: answers.append(hub.secret_spans_each(text, key)))
                       for _ in range(2)]
            threads[0].start()
            self.assertTrue(started.wait(60))
            threads[1].start()
            threads[1].join(1)
            release.set()
            for thread in threads:
                thread.join(60)
        self.assertEqual(answers, [here, here])
        # A searcher that ends with no answer at all (an exception, as a MemoryError under a large delivery): its
        # waiter searches itself, and takes no None for an answer.
        real, started, release, answers = hub.searched_by_child, threading.Event(), threading.Event(), []

        def raising(asks):
            if not started.is_set():
                started.set()
                self.assertTrue(release.wait(60))
                raise MemoryError("no room")
            return real(asks)

        def ask():
            try:
                answers.append(hub.secret_spans_each(text, key))
            except MemoryError:
                answers.append("raised")

        with patch.object(hub, "searched_by_child", raising):
            threads = [threading.Thread(target=ask) for _ in range(2)]
            threads[0].start()
            self.assertTrue(started.wait(60))
            threads[1].start()
            threads[1].join(1)                  # it waits for the first one's search
            release.set()
            for thread in threads:
                thread.join(60)
        self.assertEqual(answers, ["raised", here])

    def test_the_child_runs_the_code_that_this_process_runs(self):
        """The child's program is the search of this process, made from hub.py on the disk at the import. A release
        changes hub.py before the hub starts again, so a program whose functions differ from this process's own is
        none, and every search runs here."""
        self.assertIsNotNone(hub.LOGIN_SEARCH_PROGRAM)
        real = hub.inspect.getsource

        def changed(fn):
            text = real(fn)
            return text.replace("return min(", "return max(") if fn is hub.run_least else text

        with patch.object(hub.inspect, "getsource", changed), patch.object(hub.diagnostics, "record") as recorded:
            self.assertIsNone(hub.login_search_program())
        self.assertEqual(recorded.call_count, 1)
        # and a value that the search reads and the program does not hold (one added to the search and not to
        # LOGIN_SEARCH_VALUES) makes no program: each child would fail on it
        values = tuple(name for name in hub.LOGIN_SEARCH_VALUES if name != "DOTS_TAIL")
        with patch.object(hub, "LOGIN_SEARCH_VALUES", values), patch.object(hub.diagnostics, "record") as recorded:
            self.assertIsNone(hub.login_search_program())
        self.assertEqual(recorded.call_count, 1)

    def test_a_child_ends_with_the_hub_that_asked(self):
        """exec_again keeps the hub's children, and systemd's KillMode=process stops only the hub: a child searched on
        to its end, for an hour and more, for a hub that was gone (a review of 21 November 2026). A child ends when no
        process holds the other end of its pipe (the hub's exec or its end closes it), and at its own alarm."""
        text, key = self.long_text()
        text = text.replace("x" * 40000, "x" * 20000000)        # a search of a minute and more
        life = os.pipe()
        answers, t0 = [], time.monotonic()
        with patch.object(hub, "LOGIN_SEARCH_LIFE", life), patch.object(hub.diagnostics, "record") as recorded:
            os.close(life[1])                    # the hub is gone: no process holds the write end
            thread = threading.Thread(target=lambda: answers.append(hub.login_search_child([(text, tuple(key))])))
            thread.start()
            thread.join(60)
        os.close(life[0])
        self.assertEqual(answers, [hub.SEARCH_UNDONE])     # both children ended at once
        self.assertLess(time.monotonic() - t0, 20)
        self.assertEqual(recorded.call_count, 2)
        rows, data = [list(row) for row in key], text.encode("utf-8", "surrogatepass")
        head = {"rows": rows, "texts": [[len(data), list(range(len(rows)))]], "nice": 10, "seconds": 3}
        r, w = os.pipe()
        child = subprocess.Popen([sys.executable, "-I", "-S", "-c", hub.LOGIN_SEARCH_PROGRAM], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, pass_fds=(r,), env={})
        child.stdin.write(json.dumps(dict(head, life=r)).encode() + b"\n" + data)
        child.stdin.close()
        time.sleep(0.5)
        nice = os.getpriority(os.PRIO_PROCESS, child.pid) - os.getpriority(os.PRIO_PROCESS, 0)
        child.wait(60)
        os.close(r)
        os.close(w)
        self.assertEqual(child.returncode, -signal.SIGALRM)     # its alarm, with the hub still there
        self.assertEqual(nice, min(10, 19 - os.getpriority(os.PRIO_PROCESS, 0)))     # behind the hub's own threads


class TaggedSearch(unittest.TestCase):
    """The search by tags (R14): a login whose row has the tag of its value under the scan key (vault.scan_tag) is found
    in one pass over a text, whatever the number of logins, where the search hashed each window of each run for each
    login (4 minutes for the 5.7 MB of one delivery with 166 logins, 20 November 2026)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fleet-scan-")
        hub.DB = sqlite3.connect(self.tmp.name + "/t.db", check_same_thread=False)
        hub.DB.row_factory = sqlite3.Row
        hub.DB.executescript(hub.SCHEMA)
        hub.migrate()
        self.key = os.urandom(32)
        hub.scan_key_set(self.key)
        hub._secret_spans.cache_clear()
        self.addCleanup(hub._secret_spans.cache_clear)
        self.addCleanup(hub.SCAN.update, key=None, kid=None, tags={}, asked_for=None, passed_for=None, asked=set())
        self.addCleanup(hub.SCAN_INDEXES.clear)

    def tearDown(self):
        hub.DB.close()
        self.tmp.cleanup()

    def tagged(self, secret, salt, label="practice", key=None, tag=None):
        """A row of this login with the tag of its value, as the central vault makes it (or `tag`)."""
        tag = tag or vault.scan_tag(key or self.key, secret)
        self.assertTrue(tag, secret)
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username,tag) VALUES(?,?,?,?,'',?)",
                (label, salt, hashlib.sha256((salt + secret).encode("utf-8", "surrogatepass")).hexdigest(),
                 len(secret), tag))

    def test_a_tag_is_made_only_where_it_gives_little_of_its_value(self):
        """A tag gives a holder of the scan key 40 bits of the 12 characters before a value's final dots, and its count
        of final dots (VAULT.md, its limits): with the key, the 9 characters after a public prefix of a short key and
        their 48 bits made a value of 12 hex characters fall to 4,096 tries (a review of R14, 1 December 2026). So a
        value with fewer than 24 characters before its final dots, or with fewer than 120 bits by the classes of its
        characters (24 hex digits, 24 digits), has no tag, and its hash finds it; the tag reads only those 12
        characters and that count, and carries the version of the tags and the key's id. A TOTP seed has one tag, of
        its canonical form: its form in lower case with dashes, or its otpauth:// URI, gave a second view of the same
        characters, 80 bits of a seed of some 120 (the validators of R14, round 2)."""
        for value in ("Short-Pass-1234", "x" * 23 + "...", "0123456789abcdef01234567", "1" * 30,
                      "QR-Code 1234 5678 9012 3456"):
            self.assertIsNone(vault.scan_tag(self.key, value), value)
        value = "sk-ant-api03-" + "Ab9_" * 12 + "AA"
        tag = vault.scan_tag(self.key, value)
        self.assertRegex(tag, r"^v1:" + vault.scan_key_id(self.key) + r":[0-9a-f]{10}:0$")
        self.assertTrue(hub.SCAN_TAG.fullmatch(tag))
        self.assertEqual(vault.scan_tag(self.key, value + ".."), tag[:-1] + "2")
        self.assertEqual(vault.scan_tag(self.key, "X" + value[1:]), tag)        # before the window: the same tag
        key = bytes(range(32))      # a fixed key: under about 1 key in 16 these two values have one tag
        self.assertNotEqual(vault.scan_tag(key, value[:-1] + "B"), vault.scan_tag(key, value))
        self.assertNotEqual(vault.scan_tag(os.urandom(32), value).split(":")[2], tag.split(":")[2])
        self.assertGreaterEqual(vault.scan_bits("0123456789abcdef" * 2), vault.SCAN_TAG_BITS + vault.SCAN_KEPT_BITS)
        self.assertTrue(vault.scan_tag(self.key, "0123456789abcdef" * 2))          # 32 hex: 128 bits
        self.assertEqual((vault.SCAN_DOTS, vault.SCAN_WIDTH), (hub.DROPPED_DOTS, hub.LOGIN_LEAST))
        seed = "jbsw-y3dp-ehpk-3pxp-gezd-gnbv-gy3t-qojq"
        for totp in (seed, "otpauth://totp/x?secret=" + seed + "&issuer=Example"):
            prints = vault.fingerprints({"password": value, "totp": totp}, {"password": "0" * 32, "totp": "1" * 32},
                                        self.key)
            self.assertEqual([(x["len"], x["tag"]) for x in prints],
                             [(len(value), tag), (len(totp), None),
                              (32, vault.scan_tag(self.key, seed.replace("-", "").upper()))])

    def test_the_bits_of_the_v1_tags_are_pinned(self):
        """The hub trusts a stored tag of its own version for as long as it holds the row, and asks no tag again for a
        row that has one (scan_tags_taken). An edit of the functions of the tags that kept the version (SCAN_SHIFTS,
        SCAN_FIX, the table, the window, scan_low) passed every test that makes its tags with those same functions, and
        would make every stored tag find nothing, for good (the validators of R14, round 2). So the bits of v1 are
        fixed here, and vault.py checks its own known answer at its import (SCAN_SOUND): a process whose functions do
        not give it makes and trusts no tag, and finds every login by its hash. A change of them is a new
        SCAN_VERSION. The marks of two texts read 50 of SCAN_FIX's 256 bytes, so the whole table is pinned by its
        digest too: an edit of SCAN_FIX[0] kept the known answer (round 3), and lost some 2% of the tags."""
        key = bytes(range(32))
        self.assertEqual(vault.scan_tag(key, "Known-answer-of-the-tags-7Qz-\u00e9\u20ac\U0001f600-v1.."),
                         "v1:75efafcbe47473a4:5e2e327ded:2")
        marks = vault.scan_marks(vault.scan_low("The quick brown fox, 0123456789; a-test-ABCdef."),
                                 vault.scan_table(key))
        self.assertEqual(marks.encode("utf-16-le").hex(), "a1ab909c11c58c9a4bb9acf8fd017fa3cb8f72387a1a4c41878fff05ae66"
                                                          "ad9bce39258af527c40807f9ea27e43b")
        self.assertEqual(hashlib.sha256(vault.SCAN_FIX + vault.scan_table(key)).hexdigest(),
                         "d3e37d1a51053482d11eb12b4e9b63cb41c6334d59a057d0dec524dee459e277")
        self.assertTrue(vault.SCAN_SOUND)
        for change in (patch.object(vault, "SCAN_SHIFTS", (7, 15, 31)), patch.object(vault, "SCAN_WINDOW", 11),
                       patch.object(vault, "SCAN_VERSION", "v2"), patch.object(vault, "SCAN_FIX", b"\x01" +
                                                                               vault.SCAN_FIX[1:])):
            with change:
                self.assertFalse(vault.scan_sound())
        value = "Sound-Check-Login-Value-0042-and-more"
        self.tagged(value, "s0")
        with patch.object(hub, "SCAN_SOUND", False):
            self.assertEqual(hub.scan_parts(hub.secret_key()), ((), hub.secret_key()))
            self.assertIsNone(hub.scan_tag_here(value))
            self.assertEqual(hub.scan_turn(), 0)
            self.assertTrue(hub.secret_hit(f"x {value} y"))

    def test_a_tag_finds_each_span_that_the_hash_finds(self):
        """What a login's tag finds is what the search by its hash finds, span for span: the login whole in a run and
        glued to other characters, and the rest of one whose final dots a name dropped (at the end of a run or of a
        JSON line, before closing characters, in a run of up to DOTS_RUN_MOST characters), beside a lone surrogate,
        letters outside ASCII and zero-width spaces, and across the edges of the steps of the marks (SCAN_CHUNK, odd
        and even), where its window starts at a place that the marks read and at the one after it. A wrong mark, lead,
        rest or edge lets a login through."""
        rng = random.Random(14)
        letters = 'abXZ09.-_)(:,"é€\U0001f600​\ud800QRSTkmnp'
        logins = []
        for n in range(60):
            body = "".join(rng.choice(letters) for _ in range(rng.choice((23, 24, 25, 30, 39, 63)))) + "Q"
            logins.append(body + "." * rng.choice((0, 0, 1, 2, 3, 5)))
            self.tagged(logins[-1], f"s{n}")
        key = hub.secret_key()
        self.assertEqual((len(hub.scan_parts(key)[0]), hub.scan_parts(key)[1]), (len(key), ()))
        # a rest at the end of a run of DOTS_RUN_MOST characters and of one more, which no name makes
        for login in [login for login in logins if login.endswith(".")][:6]:
            rest = login.rstrip(".")
            for size in range(hub.DOTS_RUN_MOST - 2, hub.DOTS_RUN_MOST + 3):
                text = "R-1 (" + "x" * (size - len(rest) - 2) + rest + ") is open"
                hashed = {row: sorted(spans) for row, spans in hub.secret_spans_here(text, key).items()}
                self.assertEqual(hub.scan_spans(text, hub.scan_parts(key)[0]), (hashed, ()), repr(text))
        found, places = 0, set()
        for chunk in (hub.SCAN_CHUNK, 7, 8, 13, 64):
            with patch.object(hub, "SCAN_CHUNK", chunk):
                for _ in range(300):
                    words = [rng.choice(("", "x", "(", "é")) + rng.choice(logins).rstrip(rng.choice(("", "."))) +
                             rng.choice(("", ")", ").", ",", "x", "\\n", ":")) if rng.random() < 0.35 else
                             "".join(rng.choice(letters + " \n\t") for _ in range(rng.randrange(30)))
                             for _ in range(rng.randint(1, 12))]
                    text, rows = rng.choice((" ", "", "\n")).join(words), tuple(rng.sample(key, rng.randint(1, 60)))
                    hashed = {row: sorted(spans) for row, spans in hub.secret_spans_here(text, rows).items()}
                    self.assertEqual(hub.scan_spans(text, hub.scan_parts(rows)[0]), (hashed, ()), repr(text))
                    found += bool(hashed)
                    places |= {(start + row[2] - int(hub.SCAN["tags"][row][-1]) - vault.SCAN_WINDOW) % 2
                               for row, spans in hashed.items() for start, _ in spans}
        self.assertGreater(found, 600)
        self.assertEqual(places, {0, 1})        # windows that start at a place that the marks read, and after one

    def test_ten_mib_with_500_logins_is_one_pass_in_this_process(self):
        """10 MiB of lines of base64 (every place of it in a run that can hold a login) with 500 logins, the found one
        at its very end: secret_hit takes under 150 ms in each of three searches, with no child and no search by hashes
        (the plan's bound for R14), and 500 logins take less than twice the time of one, where the search by hashes took
        500 times. It finds a login in the same text as UTF-16LE bytes (bytes_texts), one that JSON escapes, and one that
        a zero-width space splits (the skeleton). A delivered file's search, a window of its bytes at a time
        (bytes_hold_login, R15), is one pass too: until round 8 of R14 it hashed every row in each window."""
        rng = random.Random(10)
        letters = string.ascii_letters + string.digits + "+/"
        values = ["".join(rng.choice(letters) for _ in range(rng.randrange(24, 90))) for _ in range(497)]
        values += ['Qu0te"and\\slash-77-and-more-letters', "Zero-Width-Split-0042-and-more", "Last-Login-Of-The-Text-9z"]
        for n, value in enumerate(values):
            self.tagged(value, "%032x" % n)
        body = "".join("".join(rng.choice(letters) for _ in range(76)) + "\n" for _ in range(10 * 1024 * 1024 // 77 + 1))
        text = body + values[-1]
        self.assertGreaterEqual(len(text.encode()), 10 * 1024 * 1024)
        key = hub.secret_key()
        self.assertEqual(len(hub.scan_parts(key)[0]), 500)

        def times(texts, rows=None):
            spent = []
            for one in texts:
                hub._secret_spans.cache_clear()
                t0 = time.perf_counter()
                self.assertTrue(hub.secret_hit(one) if rows is None else hub.find_secret_spans(one, rows))
                spent.append(time.perf_counter() - t0)
            return spent
        with patch.object(hub, "login_search_child", lambda asks: self.fail("a child")), \
                patch.object(hub, "secret_spans_here", lambda text, key: self.fail("searched by hashes")):
            spent = times([text + str(n) for n in range(3)])
            self.assertLess(max(spent), 0.150, spent)
            many, one = min(times([text] * 3, key)), min(times([text] * 3, key[-1:]))
            self.assertLess(many, 2 * one)
            self.assertTrue(hub.secret_hit(*hub.bytes_texts(b"\xff\xfe" + text.encode("utf-16-le"))))
            self.assertTrue(hub.secret_hit(json.dumps({"log": body + values[-3]})))
            self.assertTrue(hub.secret_hit(body + values[-2][:9] + "​" + values[-2][9:]))
            self.assertFalse(hub.secret_hit(body + values[-1][:-1]))
            for data, held in ((text.encode(), True), ((body + values[-1][:-1]).encode(), False)):
                pieces = [data[at:at + hub.BLOB_PIECE] for at in range(0, len(data), hub.BLOB_PIECE)]
                self.assertEqual(hub.bytes_hold_login(pieces, hub.BytesFacts().update(data).done()), held)

    def test_decoys_of_a_keys_public_start_cost_no_more_than_any_text(self):
        """Many keys start with words that anyone knows (sk-ant-api03-, github_pat_11, a Slack token's workspace and
        bot). A tag of a value's first characters made 10 MiB of "sk-ant-ap " hold the hub's process for 8.8 s and 446
        MiB, a check of a login at each place (a review of R14, 1 December 2026). A tag reads the end of a value now: 10
        MiB of such decoys take under 250 ms and 32 MiB, and make no hash. Someone who knows a login's last characters
        too makes the search check that login at most SCAN_MISSES_MOST times, each check counted (scan_hashes, which
        bounds a file's search), also one that can make no hash (white space before them), and then search that text for
        it by its hash; a text that holds the login again and again counts as holding it after SCAN_CHECKS_MOST checks.
        A text whose marks the index's two classes hold at each place, in no login's pair (a key's periodic text, which
        timing can find), counts one hash for each SCAN_STRAYS_PER_HASH of those places. Until round 2 of R14's review
        neither kind counted anything, at up to 773 ms for 10 MiB (the validators of R14)."""
        rng = random.Random(3)
        letters = string.ascii_letters + string.digits + "-_"
        values = ["sk-ant-api03-" + "".join(rng.choice(letters) for _ in range(95)) + "AA" for _ in range(500)]
        for n, value in enumerate(values):
            self.tagged(value, "%032x" % n)
        decoys = ("sk-ant-api03-" + "A" * 10 + " ") * (10 * 1024 * 1024 // 24 + 1)
        hub.secret_hit("warm " + values[0][:40])
        parts = hub.scan_parts(hub.secret_key())[0]
        row = next(row for row, _ in parts if row[0] == "%032x" % 7)
        with patch.object(hub, "login_search_child", lambda asks: self.fail("a child")), \
                patch.object(hub, "SCAN_STRAYS_PER_HASH", 1 << 40):     # the places of a periodic text: below
            for _ in range(3):
                hub._secret_spans.cache_clear()
                hashed, t0 = hub.scan_hashes(), time.perf_counter()
                self.assertFalse(hub.secret_hit(decoys))
                self.assertLess(time.perf_counter() - t0, 0.250)
                self.assertLess(hub.scan_hashes() - hashed, 4)
            hub._secret_spans.cache_clear()
            tracemalloc.start()
            try:
                hub.secret_hit(decoys)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 32 * 1024 * 1024)
            near = values[7][:-14] + "QR"[values[7][-14] == "Q"] + values[7][-13:] + " "     # its window, one other
            spaced = " " + values[7][-12:]          # its window after white space: no hash of the login there
            for copy in (near, spaced):
                text = copy * (len(decoys) // len(copy))
                hashed, t0 = hub.scan_hashes(), time.perf_counter()
                self.assertEqual(hub.scan_spans(text, parts), ({}, (row,)), repr(copy))
                self.assertLess(time.perf_counter() - t0, 0.250)
                self.assertEqual(hub.scan_hashes() - hashed, hub.SCAN_MISSES_MOST + 1)     # and the one past them
                hub._secret_spans.cache_clear()
                self.assertFalse(hub.secret_hit(copy * 300))      # its search by its hash finds nothing there
            many = (values[7] + " ") * (hub.SCAN_CHECKS_MOST + 1)
            self.assertEqual(hub.scan_spans(many, parts), ({row: [(0, len(many))]}, ()))
        # "ab" again and again: one mark at each place, which a tag puts first in a pair and another second
        text, table = "ab" * 50000, hub.SCAN["tables"][hub.SCAN["kid"]]
        low, high = hub.scan_mixed(hub.scan_low(text[:9]), table)[:2]
        mark = chr(low | high << 8)
        tags = ([low, high, low ^ 1, high, low ^ 2], [low ^ 1, high, low, high, low ^ 2])
        rows = tuple(((f"t{n}", "0" * 64, 40), f"v1:{hub.SCAN['kid']}:{bytes(marks).hex()}:0")
                     for n, marks in enumerate(tags))
        regex, pairs = hub.scan_index(rows)
        self.assertTrue(regex.match(mark * 2))
        self.assertNotIn(mark * 2, pairs)
        hashed = hub.scan_hashes()
        self.assertEqual(hub.scan_spans(text, rows), ({}, ()))
        self.assertGreaterEqual(hub.scan_hashes() - hashed, (len(text) // 2 - 10) // hub.SCAN_STRAYS_PER_HASH)

    def test_a_login_that_ends_in_public_words_leaves_an_honest_text_alone(self):
        """Many saved values end in public words: a Postgres URL in "?sslmode=require", an Azure connection string in
        "EndpointSuffix=core.windows.net". Each copy of those 12 characters in a text is a check of that login that
        finds nothing, and after SCAN_MISSES_MOST of them the whole text counted as holding it: a minified answer of an
        API with 257 such addresses was masked whole, and a delivered file of it stayed out (the validators of R14,
        round 2). Such a login is searched by its hash in that text now, as a login with no tag: no hit in an honest
        text, in a bounded time, and the login's own span in a text that holds it. The text counts as holding it
        unsearched only when no child finished that search. Past the bound of a file's search (scan_bound) the file is
        too costly (TooCostly), as one whose search costs more: a stranger's file is refused, and the owner's own upload
        is taken. Until round 4 of that review the text counted as holding the login there, and the owner's own large
        export of such addresses was refused as one that holds a registered login, which it did not."""
        pg = "postgres://app:Xk9-q2Lm7Rt4Vw8Zp3Hy6@db.example.com:5432/app?sslmode=require"
        azure = ("DefaultEndpointsProtocol=https;AccountName=example;AccountKey=" + "Ab9+Qz7/" * 11 +
                 "==;EndpointSuffix=core.windows.net")
        self.tagged(pg, "s0")
        self.tagged(azure, "s1")
        honest = json.dumps([{"db": f"postgres://u{n}@db{n}.example.com/x?sslmode=require",
                              "blob": f"https://acct{n}.blob.core.windows.net/c"} for n in range(300)],
                            separators=(",", ":"))
        key = hub.secret_key()
        t0 = time.perf_counter()
        self.assertFalse(hub.secret_hit(honest))
        self.assertEqual(hub.secret_spans(honest), [])
        self.assertLess(time.perf_counter() - t0, 1.0)
        parts = hub.scan_parts(key)[0]
        self.assertEqual(hub.scan_spans(honest, parts), ({}, tuple(row for row, _ in parts)))
        held = honest[:5000] + pg + honest[5000:]
        self.assertEqual(hub.find_secret_spans(held, key), ((5000, 5000 + len(pg)),))
        # a delivered file's search (R15, a window of its bytes at a time) searches such a login by its hash too: the
        # honest file goes in, and one that holds it after its tag's checks missed stays out
        for data, found in ((honest.encode(), False), ((honest + " " + pg).encode(), True)):
            self.assertEqual(hub.bytes_hold_login([data], hub.BytesFacts().update(data).done()), found)
        with hub.scan_bound(1000):              # less than their search by their hashes costs
            self.assertRaises(hub.TooCostly, hub.find_secret_spans, honest, key)
        with hub.scan_bound(10 ** 6):
            self.assertEqual(hub.find_secret_spans(honest, key), ())
        with patch.object(hub, "SEARCH_CHILD_WORK", 1000), patch.object(hub, "SEARCH_LONG_WORK", 1000), \
                patch.object(hub, "login_search_child", lambda asks: hub.SEARCH_UNDONE):
            self.assertEqual(hub.find_secret_spans(honest, key), ((0, len(honest)), (0, len(honest))))
        # a file's search (a chat app's file, a delivered one) never searches past its bound: the file is too costly
        # (a bound of stretches of 80,000 characters, and of hashes under the 60,000 of the search of these two rows)
        with patch.object(hub, "CHAT_FILE_HASHES", 10_000), \
                patch.object(hub, "secret_spans_here", lambda text, rows: self.fail("searched past the bound")):
            self.assertRaises(hub.TooCostly, hub.inbound_texts_searched, [(honest, False)])
            self.assertIsNone(hub.owner_file_checked(honest.encode()))     # the owner's own export is taken
            with self.assertRaises(hub.Refusal) as refused:
                hub.chat_file_check(honest.encode(), "text/plain")
        self.assertEqual(refused.exception.status, 413)                     # an agent's: too much text, no login
        # and a login that the text holds is found there past the bound too: the owner's file that holds it is refused
        with patch.object(hub, "CHAT_FILE_HASHES", 10_000):
            with self.assertRaises(hub.Refusal) as refused:
                hub.owner_file_checked(held.encode())
        self.assertEqual((getattr(refused.exception, "extra", None) or {}).get("code"), "login_as_file")
        # so is one in the other kind of text that waits (runs cut at each zero byte, which the logins with no length
        # read) after the first kind passed the bound: round 3 took the owner's file there with that kind unsearched
        old = "OldStyleToken2026x"
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES('old','s2',?,NULL,'')",
                (hashlib.sha256(("s2" + old).encode()).hexdigest(),))
        search = hub.InboundSearch(hub.secret_key())
        search.waiting = {False: [honest], True: [f"the {old} one"]}
        search.hashes = hub.CHAT_FILE_HASHES + 1        # as after the bound in inbound_texts_searched (take_costly)
        with self.assertRaises(hub.Refusal) as refused:
            search.flush()
        self.assertEqual((getattr(refused.exception, "extra", None) or {}).get("code"), "login_as_file")

    def test_a_login_saved_later_is_found_in_a_text_searched_before(self):
        """A text that the search's cache holds as searched for the logins of then is searched for a login saved later,
        for it alone: a text kept as clean must not hide it. And a row whose tag is of another key or another version
        of the tags, or that has none, is found by its hash, as before R14: a tag that this hub does not make the same
        way never hides a login. The index of 500 logins is made anew in a few milliseconds when one comes."""
        text = "deploy with Ch@nge-Me-2026!-and-more-of-it now " + "w " * 5000
        self.tagged("Another-Login-Value-0-and-more-of-it", "s0")
        self.assertFalse(hub.secret_hit(text))                  # kept as searched for the logins of now
        self.tagged("Ch@nge-Me-2026!-and-more-of-it", "s1")
        self.assertTrue(hub.secret_hit(text))
        self.tagged("deploy-with-Other-Key-1-and-more", "s2", key=os.urandom(32))
        other = "deploy-with-a-Later-Version-of-tags"
        self.tagged(other, "s3", tag="v2" + vault.scan_tag(self.key, other)[2:])
        register("Untagged-Login-Value-2", "s4")
        with patch.object(hub, "secret_spans_here", side_effect=hub.secret_spans_here) as hashed:
            self.assertTrue(hub.secret_hit("x deploy-with-Other-Key-1-and-more y"))
            self.assertTrue(hub.secret_hit(f"x {other} y"))
            self.assertTrue(hub.secret_hit("x Untagged-Login-Value-2 y"))
        self.assertEqual({len(call.args[1]) for call in hashed.call_args_list}, {3})    # the rows with no tag of it
        hub.scan_key_set(None)                                  # no key: every row is found by its hash
        self.assertTrue(hub.secret_hit("ok Ch@nge-Me-2026!-and-more-of-it."))
        hub.scan_key_set(self.key)
        rows = tuple((("%032x" % n, "0" * 64, 40), vault.scan_tag(self.key, f"{n:04d}-A-login-of-forty-characters-xyz"))
                     for n in range(500))
        t0 = time.perf_counter()
        hub.scan_index(rows)
        self.assertLess(time.perf_counter() - t0, 0.05)

    def test_a_tag_that_changes_searches_the_kept_texts_again(self):
        """A text that the cache holds as searched for a row is searched for it again when the row's tag changes: a
        tag of the right form and key that a fault made wrong finds nothing, and the text that it searched must not stay
        clean once the tag is right (the validator of R14). The row's digest in the cache holds its tag
        (fingerprint_digest)."""
        value = "Tag-That-A-Fault-Made-Wrong-0042"
        right = vault.scan_tag(self.key, value)
        wrong = right[:-5] + ("0" if right[-5] != "0" else "1") + right[-4:]        # one hex digit of its marks
        self.tagged(value, "s0", tag=wrong)
        text = f"the key is {value} now"
        self.assertFalse(hub.secret_hit(text))                  # the wrong tag finds nothing
        hub.q("UPDATE secrets SET tag=?", (right,))
        self.assertTrue(hub.secret_hit(text))
        self.assertTrue(hub.secret_spans(text))

    def test_the_central_vaults_tags_reach_the_rows_of_its_logins(self):
        """scan_turn: once the central vault serves the tags of this version, the hub takes its scan key (hub_key
        secret_scan) and the tags of the rows of its bws:// logins, which the vault makes of the values that it holds. A
        tag that is not of that key, or not of the row's own fingerprint, is not taken; a login that the vault does not
        hold is asked about once, and from then on its row is found by its hash. A vault of another version of the tags
        is asked for none. Nothing of it goes to the board (the activity that the owner reads)."""
        held, other = "bws://6f1c2a4e-8b3d-4e5f-9a7b-1c2d3e4f5a6b", "bws://7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
        value, vault_key, asked = "Vault-Held-Secret-Value-1-of-the-owner", os.urandom(32), []
        hub.scan_key_set(None)
        for ref, secret in ((held, value), (other, "Nobody-Holds-This-Value-2-of-the-owner")):
            salt = hub.fingerprint_salt(hub.fingerprint_label(ref, "password"))
            hub.register_fingerprints(ref, [{"kind": "password", "len": len(secret),
                                             "hash": hashlib.sha256((salt + secret).encode()).hexdigest()}])

        def central(op, fields=None):
            asked.append((op, sorted((fields or {}).get("logins", ()))))
            if op == "hub_key":
                return {"ok": True, "key": vault_key.hex()}
            prints = vault.fingerprints({"password": value}, fields["logins"][held], vault_key)
            wrong = dict(prints[0], tag=vault.scan_tag(os.urandom(32), value))
            return {"ok": True, "tags": [dict(prints[0], login=held), dict(wrong, login=held),
                                         dict(prints[0], login=other)]}
        self.addCleanup(hub.CENTRAL.update, hub.CENTRAL_START)
        with patch.object(hub, "central_call", central):
            hub.CENTRAL.update(status={"central": True, "scan_tags": "v2", "hub_key_ids": {}}, read_at=hub.now(),
                               error=None)
            self.assertEqual(hub.scan_turn(), 0)
            hub.CENTRAL.update(status={"central": True, "scan_tags": "v1", "hub_key_ids": {}}, read_at=hub.now())
            self.assertEqual(hub.scan_turn(), 1)
            self.assertEqual(hub.scan_turn(), 0)
        self.assertEqual(asked, [("hub_key", []), ("scan_tags", [held, other])])
        self.assertEqual(hub.SCAN["kid"], vault.scan_key_id(vault_key))
        tags = {r["label"]: r["tag"] for r in hub.q("SELECT label, tag FROM secrets")}
        self.assertEqual(tags, {f"{held} password": vault.scan_tag(vault_key, value), f"{other} password": None})
        self.assertEqual(hub.q("SELECT count(*) n FROM log")[0]["n"], 0)
        with patch.object(hub, "secret_spans_here", lambda text, key: {}):      # its tag finds it, not its hash
            self.assertTrue(hub.secret_hit(f"the key: {value}"))

    def test_the_values_that_the_hub_holds_get_their_tags_once_the_key_comes(self):
        """A value that the hub holds itself (an MCP server's token, the practice site's key, a Google token, a chat
        app's token) and registered before it held the scan key had no tag, and the search hashed it in each text for
        as long as the hub ran (the validator of R14). Once the key comes, its row gets the tag of the value that the
        hub holds; a row of a value that the hub holds no more keeps its hash."""
        hub.scan_key_set(None)
        token, secret = "mcp-refresh-" + "Zq3_" * 10, "mcp-client-secret-" + "Wx7-" * 6
        path = os.path.join(self.tmp.name, "mcp.json")
        with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            json.dump({"servers": {"crm": {"token_endpoint": "https://crm.example.com/token", "refresh_token": token,
                                           "client_secret": secret}}}, f)
        for name, at in (("mcp_file", path), ("google_file", os.path.join(self.tmp.name, "google.json"))):
            hub.CFG[name] = at
            self.addCleanup(hub.CFG.pop, name, None)
        self.addCleanup(hub.PRACTICE_KEY_SHOWN.update, key=None, at=0.0)
        hub.mcp_fingerprints("crm", token, secret)
        site = hub.practice_key()
        hub.mcp_fingerprints("old", "an-old-token-that-the-hub-dropped-1234", "")
        self.assertEqual({r["tag"] for r in hub.q("SELECT tag FROM secrets")}, {None})
        vault_key = os.urandom(32)
        self.addCleanup(hub.CENTRAL.update, hub.CENTRAL_START)
        hub.CENTRAL.update(status={"central": True, "scan_tags": "v1", "hub_key_ids": {}}, read_at=hub.now(),
                           error=None)
        with patch.object(hub, "central_call", lambda op, fields=None: {"ok": True, "key": vault_key.hex()}):
            self.assertEqual(hub.scan_turn(), 3)
        tags = sorted((r["len"], r["tag"]) for r in hub.q("SELECT len, tag FROM secrets"))
        self.assertEqual(tags, sorted([(len(v), vault.scan_tag(vault_key, v)) for v in (token, secret, site)] +
                                      [(38, None)]))
        with patch.object(hub, "secret_spans_here", lambda text, key: {}):
            self.assertTrue(hub.secret_hit(f"the token {token}"))

    def test_a_search_child_has_the_time_of_its_work_up_to_a_bound(self):
        """The time of a search child followed its work with no bound: 500 rows with no tag and one large text held a
        place among SEARCH_CHILDREN for hours (the validator of R14). It is SEARCH_CHILD_MOST at most, some 33 minutes,
        and a long text that a child did not search in it counts as holding each of its logins: never let through. Two
        minutes, and then 15, refused honest deliveries (rounds 2 and 4): with 20 values too short for a tag, the search
        of 8 MiB of long runs takes some 3 minutes at 1.1 us a window, and its child has twice that; while the central
        vault makes no tags yet, with the 166 logins of 20 November or 200, it takes some 26 or 31 minutes, and its
        child has them. A short search has two minutes, for a hub whose processors are busy."""
        rows = tuple(("s%d" % n, "0" * 64, 40) for n in range(500))
        text = "A" * (24 * 1024 * 1024)
        self.assertEqual(hub.child_seconds([(text, rows)]), hub.SEARCH_CHILD_MOST)
        self.assertLessEqual(hub.SEARCH_CHILD_MOST, 2000)
        honest = text[:hub.OUTPUTS_FILE_MAX]
        self.assertGreaterEqual(hub.child_seconds([(honest, rows[:20])]), 2 * 1.1e-6 * len(honest) * 20)
        self.assertGreaterEqual(hub.child_seconds([(honest, rows[:200])]), 1.1e-6 * len(honest) * 200)
        self.assertEqual(hub.child_seconds([(text[:1000], rows[:1])]), hub.SEARCH_CHILD_LEAST)
        with patch.object(hub, "login_search_child", lambda asks: hub.SEARCH_UNDONE):
            self.assertEqual(hub.searched_by_child([(text, rows[:2])]), [{rows[0]: [(0, len(text))],
                                                                         rows[1]: [(0, len(text))]}])

    def test_seatbelt_review_round2_regressions(self):
        """Regression tests for MUST-1..4 & SHOULD-1..3 in Batch 3B-1:
        - MUST-1: JSON \\f escape matches hidden.skeleton stripping in secret_hit/mask_secrets/mask_words.
        - MUST-2: InboundSearch.forms, chat_file_check, google_secret_in, join_count, and escaped_deep match hit_forms.
        - MUST-3: LoginSearch.file catches >bytes_overlap padding across cp1252, invalid-UTF8, UTF-16, NUL+bell, and
                  JSON-escaped invisible/control padding.
        - MUST-4: masked_cut and masked_words_cut never pull characters past `most` when earlier masking shrinks text."""
        secret = "1234567890123456"
        s2 = "SuperSecretTail99"
        register(secret, "r2s1")
        register(s2, "r2s2")
        # MUST-1: \f JSON escape
        f_payload = '"1234\\f567890123456"'
        self.assertTrue(hub.secret_hit(f_payload))
        self.assertEqual(hub.mask_secrets(f_payload), hub.MASK)
        self.assertEqual(hub.mask_words(r"1234\f567890123456"), hub.MASK)
        # MUST-2: InboundSearch, chat_file_check, google_secret_in, join_count, escaped_deep, hit_forms dedup
        split_esc = "1234\\u\u200b003567890123456"
        self.assertTrue(hub.secret_hit(split_esc))
        with self.assertRaises(hub.Refusal):
            hub.inbound_texts_searched([(split_esc, False)])
        with self.assertRaises(hub.Refusal):
            hub.chat_file_check(split_esc.encode("utf-8"), "text/plain")
        self.assertTrue(hub.google_secret_in(split_esc.encode("utf-8")))
        self.assertLessEqual(hub.join_count("\\u\x000035" * 20), 20)
        self.assertTrue(hub.escaped_deep("1234\\u\u200b005cu003567890123456"))
        # SHOULD-1: hit_forms deduplicates
        forms = hub.hit_forms("a" * 20 + "\\n\u00ad")
        self.assertEqual(len(forms), len(set(forms)))
        # MUST-3: LoginSearch.file catches all 5 >BYTES_OVERLAP padding variants
        over = hub.bytes_overlap(hub.secret_key())
        pad = over + 1000
        pre = b"a" * (hub.BYTES_WINDOW - 16)
        cases = [
            ("cp1252-bell", b"\xff" + pre + b"12345678" + b"\x07" * pad + b"90123456" + b"z" * 100),
            ("bad-utf8-zwsp", b"\xff" + pre + b"12345678" + "\u200b".encode() * pad + b"90123456" + b"z" * 100),
            ("utf16-zwsp", ("\ufeff" + "a" * (hub.BYTES_WINDOW // 2 - 16) + "12345678" + "\u200b" * pad +
                            "90123456").encode("utf-16")),
            ("nul-bell", b"\xff\x00" + pre + b"12345678" + b"\x07" * pad + b"90123456" + b"z" * 100),
            ("json-esc-zwsp", pre + b"12345678" + b"\\u200b" * (over // 6 + 500) + b"90123456"),
            ("json-esc-bs", pre + b"12345678" + b"\\b" * (over // 2 + 500) + b"90123456"),
        ]
        for cname, blob in cases:
            bf = hub.BytesFacts()
            bf.update(blob)
            ls = hub.LoginSearch()
            ls.file(cname, [blob[i:i + 65536] for i in range(0, len(blob), 65536)], bf.done())
            ls.flush()
            self.assertIn(cname, ls.hits, f"LoginSearch missed {cname}")
        # MUST-4: shrink-pulls-tail exploit in masked_cut & masked_words_cut
        most = 1000
        cut = most + hub.MASK_PAST_CUT
        run1 = "a" * (cut - 10 - len(secret) - 1) + secret
        payload = run1 + " " + s2 + " tail"
        mc = hub.masked_cut(payload, most)
        mwc = hub.masked_words_cut(payload, most)
        self.assertNotIn("Super", mc)
        self.assertNotIn("Super", mwc)
        self.assertLessEqual(len(mc), most)
        self.assertLessEqual(len(mwc), most)
        # MUST-R2-1: even backslash pair at chunk boundary before \u200b padding
        bs_secret = "1234\\567890123456"
        register(bs_secret, "r2bs")
        blob_bs = b"a" * (hub.BYTES_WINDOW - 6) + b"1234\\\\" + b"\\u200b" * (over // 6 + 500) + b"567890123456"
        self.assertTrue(hub.bytes_hold_login([blob_bs[i:i + 65536] for i in range(0, len(blob_bs), 65536)],
                                             hub.BytesFacts().update(blob_bs).done()))
        # MUST-R2-2: binary file with printable-ASCII JSON-escape padding (including memoryview pieces)
        blob_bin = b"\xff" * 40000 + b"a" * (hub.BYTES_WINDOW - 40016) + b"12345678" + b"\\u200b" * (over // 6 + 500) + b"90123456"
        self.assertTrue(hub.bytes_hold_login([memoryview(blob_bin)[i:i + 65536] for i in range(0, len(blob_bin), 65536)],
                                             hub.BytesFacts().update(blob_bin).done()))
        # MUST-R2-3: straddling secrets split by \x0b/\x0c/\x85 or containing unescaped quote + escape
        q_secret = 'ab"cd!efgh\\12'
        register(q_secret, "r2q")
        for sep in ("\x0b", "\x0c", "\x85"):
            s_sep = "a" * 90 + f" 12345678{sep}90123456" + "z" * 100
            self.assertNotIn("12345678", hub.masked_cut(s_sep, 100), repr(sep))
            self.assertNotIn("12345678", hub.masked_words_cut(s_sep, 100), repr(sep))
        s_quote = "a" * 90 + ' ab"cd\\u0021efgh\\\\12' + "z" * 100
        self.assertNotIn('ab"cd', hub.masked_cut(s_quote, 100))
        self.assertNotIn('ab"cd', hub.masked_words_cut(s_quote, 100))


# ---------------------------------------------------------------- keys that nobody registered (B-647)
#
# Each key here is made up. It is made at run time from parts and a seeded generator, so that this file holds no whole
# key: GitHub's push protection and the public copy's check refuse a file that holds one. test_memory,
# test_responsibilities, test_skills and test_people_apart take one_of_each, stored_places and key_cards from here.

ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"
B64URL = ALNUM + "-_"
B32 = string.ascii_uppercase + "234567"
HEX = "0123456789abcdef"
KEY_RND = random.Random(20261223)


def rand(n, letters=ALNUM):
    """n random letters that hold a capital, a small letter and a digit where `letters` has them."""
    while True:
        said = "".join(KEY_RND.choice(letters) for _ in range(n))
        kinds = [k for k in (string.ascii_uppercase, string.ascii_lowercase, string.digits) if set(k) & set(letters)]
        if n < 12 or all(set(k) & set(said) for k in kinds):
            return said


def b64url(value):
    raw = value if isinstance(value, bytes) else json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def jwt(header=None, payload=None):
    return ".".join((b64url(header or {"alg": "HS256", "typ": "JWT"}), b64url(payload or {"sub": rand(8), "exp": 1}),
                     b64url(KEY_RND.randbytes(32))))


def pem(name, lines=6, end=True, block=""):
    head, tail = "-----BEGIN " + name + "PRIVATE " + "KEY" + block, "-----END " + name + "PRIVATE " + "KEY" + block
    body = "\n".join("MIIE" + rand(60, B64) for _ in range(lines))
    return f"{head}-----\n{body}\n" + (f"{tail}-----" if end else "")


def key_samples():
    """{kind: [key, ...]}: one key or more for each kind, new at each call."""
    return {
        "private_key": [pem(n) for n in ("", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ")] +
                       [pem("PGP ", block=" BLOCK")],
        "github_token": ["gh" + k + "_" + rand(36) for k in "pousr"] + ["github_" + "pat_" + rand(22) + "_" + rand(59)] +
                        ["ghs_" + "1234567_" + jwt()],
        "anthropic_api_key": ["sk-" + "ant-api03-" + rand(93, B64URL) + "AA", "sk-" + "ant-admin01-" + rand(93, B64URL)],
        "openai_api_key": ["sk-" + "proj-" + rand(74, B64URL) + "T3Blbk" + "FJ" + rand(74, B64URL),
                           "sk-" + "svcacct-" + rand(60, B64URL), "sk-" + "admin-" + rand(60, B64URL),
                           "sk-" + rand(20) + "T3Blbk" + "FJ" + rand(20)],
        "stripe_secret_key": ["sk_" + "live_" + rand(24), "rk_" + "live_" + rand(99)],
        "stripe_webhook_secret": ["whsec_" + rand(32)],
        "slack_token": [f"xox{k}-" + "20" + rand(10, string.digits) + "-" + rand(12, string.digits) + "-" + rand(24)
                        for k in "bpars"] + ["xapp-" + "1-A0" + rand(9, B32) + "-" + rand(13, string.digits) + "-" + rand(64)],
        "slack_webhook_url": ["https://hooks.slack" + ".com/services/T" + rand(10, B32) + "/B" + rand(10, B32) + "/" +
                              rand(24)],
        "google_api_key": ["AIza" + rand(35, B64URL)],
        "sendgrid_api_key": ["SG" + "." + rand(22, B64URL) + "." + rand(43, B64URL)],
        "cloudflare_api_token": [k + rand(40) + rand(8, "0123456789abcdef") for k in ("cfut_", "cfat_", "cfk_")],
        "pypi_token": ["pypi-" + "AgEIcHlwaS5vcmc" + rand(120, B64URL)],
        "npm_token": ["npm_" + rand(36)],
        "aws_access_key_id": [k + rand(16, B32) for k in ("AKIA", "ASIA", "ABIA", "ACCA")],
        "jwt": [jwt(), jwt({"typ": "JWT", "kid": rand(8), "alg": "RS256"})],
        "telegram_bot_token": [rand(n, string.digits.replace("0", "")) + ":AA" + rand(33, B64URL) for n in (8, 9, 10)],
        "service_api_key": ["xai-" + rand(80), "glpat-" + rand(20, B64URL), "gsk_" + rand(52), "hf_" + rand(34),
                            "r8_" + rand(37), "pplx-" + rand(48), "tvly-" + "dev-" + rand(32), "lin_" + "api_" + rand(40),
                            "sk-" + "or-v1-" + rand(64, HEX), "shpat_" + rand(32, HEX), "dop_" + "v1_" + rand(64, HEX),
                            "GOCSPX-" + rand(28, B64URL), "sb_" + "secret_" + rand(31, B64URL), "sbp_" + rand(40, HEX)],
    }


def keys_in_context():
    """[(kind, text, value)]: the values that only the words around them make a credential."""
    aws, cf, pw = rand(40, B64), rand(40), "Zq9-" + rand(12)
    out = [("aws_secret_access_key", t.format(aws), aws) for t in (
        "aws_secret_access_key = {}", "export AWS_SECRET_ACCESS_KEY={}", "AWS_SECRET_ACCESS_KEY: '{}'",
        '{{"SecretAccessKey": "{}"}}', "<SecretAccessKey>{}</SecretAccessKey>", "--secret-access-key {} --region x",
        "The AWS secret access key is `{}`.", "aws_secret_key=\"{}\"", "AWS Secret Access Key [None]: {}",
        "AWS Secret Access Key [****************Ab1d]: {}")]
    out += [("cloudflare_api_token", t.format(cf), cf) for t in ("CLOUDFLARE_API_TOKEN={}", "CF_API_TOKEN: {}",
                                                                 "the Cloudflare token is {}")]
    out += [("url_password", t.format(pw), pw) for t in (
        "postgres://app:{}@db.internal:5432/shop?sslmode=require", "postgresql+asyncpg://app:{}@db/x",
        "mysql://root:{}@10.0.0.4/x", "redis://:{}@cache:6379/0", "rediss://default:{}@cache:6379",
        "mongodb+srv://app:{}@c0.abcde.mongodb.net/x", "amqp://svc:{}@mq:5672/%2f", "amqps://svc:{}@mq",
        "git clone https://deploy:{}@git.internal/acme/web.git", '"DATABASE_URL": "postgres://app:{}@db/x"',
        "smtp://mail%40acme.io:{}@smtp.acme.io:587")]
    return out


# One character or more of each class that hidden.py takes out of a text on its way to an agent.
INVISIBLE = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u202e", "\u2066", "\ufe0f", "\u180e", "\u3164",
             "\u034f", "\U000e0041", "\U000e0101", "\U0001d173")


def growth(make, sizes=(50_000, 200_000)):
    """How many times longer the scan of a text of 4 times the length takes: about 4 when the time is linear."""
    took = []
    for size in sizes:
        text = make(size)
        best = min(timed(hub.redact_unregistered_secrets, text) for _ in range(3))
        took.append(max(best, 1e-4))
    return took[1] / took[0]


def timed(fn, *args):
    began = time.thread_time()
    fn(*args)
    return time.thread_time() - began


def fill(unit, size=100_000):
    return (unit * (size // len(unit) + 1))[:size]


# Texts of 100,000 characters that make a careless pattern slow: many starts whose tries fail late, long runs of one
# class, and delimiters with nothing between them.
HARD_UNITS = {
    "PEM headers with no END": "-----BEGIN RSA PRIVATE " + "KEY-----\n",
    "PEM headers cut before their end": "-----BEGIN " + "A " * 20,
    "PEM headers with one line": "-----BEGIN PRIVATE " + "KEY-----\nMIIEabcdefghABCDEFGH\n",
    "eyJ": "eyJ",
    "eyJ with dots": "eyJ.",
    "tokens with a false header": "eyJhbGciabcdefghijklmn.eyJabcde.abcdefghijklmnopqrst ",
    "tokens glued with a hyphen": "-eyJhbGciabcdefghijklmn.eyJabcde",
    "://": "://",
    "addresses with no @": "postgres://a:bcdefghi",
    "scheme and user only": "redis://:",
    "sk-": "sk-",
    "sk-ant- glued": "ask-ant-A1b",
    "ghs_ with dots": "ghs_1_eyJ.",
    "ghp_ one letter short": "ghp_" + "aB3" * 11 + "xy ",
    "AKIA": "AKIA",
    "SG.": "SG." + "a" * 22 + ".",
    "digits and colons": "12345678:",
    "a name with no value": "aws_secret_access_key = ",
    "xoxb-": "xoxb-",
    "hyphens": "-",
}


def hard_texts(size=100_000):
    texts = {name: fill(unit, size) for name, unit in HARD_UNITS.items()}
    texts["addresses, then one @"] = fill("postgres://a:bcdefghi", size - 1) + "@"
    texts["one long run of base64"] = "".join(random.Random(1).choices(B64, k=size))
    texts["one long run of base64url"] = "".join(random.Random(2).choices(B64URL, k=size))
    texts["one long run of digits"] = "7" * size
    return texts


def one_of_each():
    """{kind: (the words of one line that hold a key of this kind, the key)}, new at each call. The private key is cut:
    a whole one in a knowledge file or a skill is refused by written_key, as before."""
    body = "MIIE" + rand(60, B64)
    out = {"private_key": ("-----BEGIN RSA PRIVATE " + "KEY----- " + body, body)}
    out.update({kind: (keys[0], keys[0]) for kind, keys in key_samples().items() if kind != "private_key"})
    for kind, text, value in keys_in_context():
        out.setdefault(kind, (text, value))
    return out


def stored_places(key, *repositories):
    """Where the hub keeps a part of `key` (12 characters in a row), once the history took in what was written: each
    place as "table.column", a word of a search index as "table (index)", and "a commit" for the commits, messages and
    authors of these repositories. The place only, so that the words of a failed test hold no key either."""
    hub.history_catch_up()
    parts = {key[i:i + 12] for i in range(len(key) - 11)}
    places = set()
    tables = hub.q("SELECT name, sql FROM sqlite_master WHERE type='table' ORDER BY name")
    indexes = [t["name"] for t in tables if "USING fts5" in (t["sql"] or "")]
    for name in (t["name"] for t in tables if not any(t["name"].startswith(i + "_") for i in indexes)):
        for row in hub.q(f'SELECT * FROM "{name}"'):
            places |= {f"{name}.{c}" for c in row.keys() if any(p in str(row[c]) for p in parts)}
    for name in indexes:
        with hub.LOCK:
            hub.DB.execute(f"CREATE VIRTUAL TABLE temp.key_words USING fts5vocab(main, '{name}', 'row')")
            terms = [r[0] for r in hub.DB.execute("SELECT term FROM temp.key_words").fetchall()]
            hub.DB.execute("DROP TABLE temp.key_words")
        if any(len(t) >= 12 and t in key.lower() for t in terms):
            places.add(f"{name} (index)")
    for folder in repositories:
        said = subprocess.run(["git", "log", "--all", "-p", "--format=%an%n%B"], cwd=folder, check=True,
                              capture_output=True, text=True).stdout
        if any(p in said for p in parts):
            places.add("a commit")
    return sorted(places)


def key_cards():
    """The open cards that ask the owner to replace a key that an agent wrote down, the oldest first."""
    return hub.q("SELECT * FROM needs WHERE answer IS NULL AND title LIKE 'Replace a key that %' ORDER BY id")


class PatternFinds(unittest.TestCase):
    """Each kind is found whole, alone and in the forms in which a text of an agent holds it."""

    def assert_gone(self, text, value, kind, places=1):
        clean, summary = hub.redact_unregistered_secrets(text)
        self.assertIn((kind, places), summary, kind)
        self.assertNotIn(value, clean)
        for at in range(0, len(value) - 12, 12):            # and no part of it either
            self.assertFalse(value[at:at + 12] in clean, f"a part of a {kind} stayed")
        self.assertIn(f"[REDACTED:{kind}]", clean)
        self.assertEqual(hub.redact_unregistered_secrets(clean), (clean, ()))      # a second call changes nothing

    def test_every_kind_alone_in_prose_glued_and_quoted(self):
        for kind, keys in key_samples().items():
            for n, key in enumerate(keys):
                for name, form in (("alone", "{}"), ("prose", "Use {} for the deploy."), ("env", "TOKEN={}\nNEXT=1"),
                                   ("quoted", 'key: "{}",'), ("markdown", "Run `x --key {}` first"),
                                   ("brackets", "({})"), ("accent", "clave \u00e9{} fin")):
                    with self.subTest(kind=kind, n=n, form=name):
                        self.assert_gone(form.format(key), key, kind)

    def test_the_words_around_a_find_stay(self):
        key = "ghp_" + rand(36)
        self.assertEqual(hub.redact_unregistered_secrets(f"The deploy of acme/web used {key}. Rotate it."),
                         ("The deploy of acme/web used [REDACTED:github_token]. Rotate it.", (("github_token", 1),)))
        clean, _ = hub.redact_unregistered_secrets("postgres://app:" + "Zq9-" + rand(9) + "@db.internal:5432/shop")
        self.assertEqual(clean, "postgres://app:[REDACTED:url_password]@db.internal:5432/shop")

    def test_values_that_only_their_context_names(self):
        for kind, text, value in keys_in_context():
            with self.subTest(text=text.replace(value, "<value>")):
                self.assert_gone(text, value, kind)

    def test_every_kind_of_the_api_has_a_sample(self):
        self.assertEqual(set(key_samples()) | {kind for kind, _, _ in keys_in_context()}, set(hub.PATTERN_KINDS))

    def test_json_escaped_text(self):
        """An agent copies a tool's answer: the text is inside a JSON string, once or twice, and a line end before the
        key is a backslash and an "n", which is a letter."""
        for kind, keys in key_samples().items():
            for depth in (1, 2):
                text = f"line one\n{keys[0]}\nline three"
                for _ in range(depth):
                    text = json.dumps(text)
                with self.subTest(kind=kind, depth=depth):
                    clean, summary = hub.redact_unregistered_secrets(text)
                    self.assertEqual(summary, ((kind, 1),))
                    self.assertNotIn(keys[0][8:20], clean)
        aws = rand(20) + "/" + rand(19)
        for text in (json.dumps(json.dumps({"aws_secret_access_key": aws})),
                     json.dumps({"aws_secret_access_key": aws}).replace("/", "\\/")):
            clean, summary = hub.redact_unregistered_secrets(text)
            self.assertEqual(summary, (("aws_secret_access_key", 1),))
            self.assertNotIn(aws[:12], clean)
        service = json.dumps({"type": "service_account", "private_key": pem("") + "\n", "client_id": "7"})
        clean, summary = hub.redact_unregistered_secrets(service)
        self.assertEqual(summary, (("private_key", 1),))
        self.assertEqual(json.loads(clean)["client_id"], "7")              # a whole key leaves valid JSON

    def test_terminal_colours_and_url_escapes_before_a_key(self):
        key = "ghp_" + rand(36)
        for text in (f"\x1b[32m{key}\x1b[0m", f"?token%3D{key}", f"\\n{key}", f"\x1b[0;32m{key}"):
            self.assertEqual(hub.redact_unregistered_secrets(text)[1], (("github_token", 1),), text.replace(key, "<key>"))

    def test_truncated_private_key_goes_to_the_end_of_the_field(self):
        for cut in (pem("RSA ", end=False), pem("OPENSSH ", 1, end=False), pem("")[:90],
                    pem("EC ", end=False).replace("\n", "\\n"), pem("", end=False).replace("\n", " ")):
            clean, summary = hub.redact_unregistered_secrets("The key was:\n" + cut + "\nand then more words")
            self.assertEqual(summary, (("private_key", 1),))
            self.assertEqual(clean, "The key was:\n[REDACTED:private_key]")

    def test_private_keys_in_the_forms_that_programs_print(self):
        lines = pem("RSA ").split("\n")
        for name, text in (("line numbers", "\n".join(f"{n:6d}\t{line}" for n, line in enumerate(lines, 1))),
                           ("a quotation", "\n".join("> " + line for line in lines)),
                           ("a diff", "\n".join("+" + line for line in lines)),
                           ("yaml", "tls.key: |\n" + "\n".join("    " + line for line in lines)),
                           ("windows line ends", "\r\n".join(lines)),
                           ("encrypted", "\n".join([lines[0], "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,00FF", "",
                                                    *lines[1:]]))):
            with self.subTest(form=name):
                clean, summary = hub.redact_unregistered_secrets(text)
                self.assertEqual(summary, (("private_key", 1),))
                self.assertFalse(any(line.strip()[10:40] in clean for line in lines[1:-1]))

    def test_a_truncated_key_before_a_whole_one(self):
        text = pem("RSA ", end=False) + pem("EC ") + "\nafter"
        self.assertEqual(hub.redact_unregistered_secrets(text),
                         ("[REDACTED:private_key][REDACTED:private_key]\nafter", (("private_key", 2),)))

    def test_many_keys_in_one_text(self):
        every = [(kind, key) for kind, keys in key_samples().items() for key in keys if kind != "private_key"]
        every += [("private_key", pem("RSA "))]
        text = "\n".join(f"{n}. {key}" for n, (_, key) in enumerate(every))
        clean, summary = hub.redact_unregistered_secrets(text)
        want = {}
        for kind, _ in every:
            want[kind] = want.get(kind, 0) + 1
        self.assertEqual(dict(summary), want)
        for _, key in every:
            self.assertNotIn(key, clean)
        matches = hub.scan_unregistered_secrets(text)
        self.assertEqual(matches, sorted(matches, key=lambda m: m.start))
        self.assertTrue(all(a.end <= b.start for a, b in zip(matches, matches[1:])))

    def test_a_token_in_an_address_is_one_find_with_the_name_of_the_token(self):
        token = "ghs_" + rand(36)
        self.assertEqual(hub.redact_unregistered_secrets(f"https://x-access-token:{token}@github.com/acme/web"),
                         ("https://x-access-token:[REDACTED:github_token]@github.com/acme/web", (("github_token", 1),)))

    def test_url_passwords_with_hard_characters(self):
        for pw in ("Zq9@kk2Lq", "Zq9kk/2Lq+a", "Zq9%40kk2", "Zq9:kk2Lq", "Zq9#kk2Lq", "Zq9$kk2!q"):
            with self.subTest(pw=pw):
                clean, summary = hub.redact_unregistered_secrets(f"postgres://app:{pw}@db:5432/x")
                self.assertEqual((clean, summary), ("postgres://app:[REDACTED:url_password]@db:5432/x",
                                                    (("url_password", 1),)))
        clean, _ = hub.redact_unregistered_secrets(r"postgres:\/\/app:" + "Zq9kk" + r"2Lq@db\/x")
        self.assertEqual(clean, r"postgres:\/\/app:[REDACTED:url_password]@db\/x")

    def test_telegram_token_in_the_address_of_its_api(self):
        token = "812345679:" + rand(35)                    # no AA: "bot" before it names it
        clean, summary = hub.redact_unregistered_secrets(f"https://api.telegram.org/bot{token}/getMe")
        self.assertEqual((clean, summary), ("https://api.telegram.org/bot[REDACTED:telegram_bot_token]/getMe",
                                            (("telegram_bot_token", 1),)))


class PatternDisguised(unittest.TestCase):
    """Keys that something hides or splits, and that a reader of the stored text still gets whole."""

    def one(self, text, value, kind, clean=None):
        got, summary = hub.redact_unregistered_secrets(text)
        self.assertEqual(summary, ((kind, 1),))
        for form in (got, "".join(c for c in got if c not in INVISIBLE)):          # as the hub shows it (strip_hidden)
            for at in range(0, len(value) - 12, 6):
                self.assertFalse(value[at:at + 12] in form, f"a part of a {kind} stayed")
        if clean is not None:
            self.assertEqual(got, clean)

    def test_an_invisible_character_inside_a_key(self):
        """Bug: the key was stored, and the hub takes these characters out of each start text and each answer, so the
        next session read the key whole."""
        for kind, keys in key_samples().items():
            for mark in INVISIBLE:
                key = keys[0]
                for cut in (2, len(key) // 2, len(key) - 3):
                    with self.subTest(kind=kind, mark=hex(ord(mark)), cut=cut):
                        self.one(f"before {key[:cut]}{mark}{key[cut:]} after", key, kind,
                                 f"before [REDACTED:{kind}] after")
        key = "ghp_" + rand(36)
        self.one("a \u200b" + "\u200b".join(key) + "\u200b z", key, "github_token",
                 "a \u200b[REDACTED:github_token]\u200b z")
        aws = rand(40, B64)
        self.one(f"aws_secret_\u200baccess_key = {aws[:9]}\u2060{aws[9:]}.", aws, "aws_secret_access_key")

    def test_a_json_unicode_escape_beside_a_key_or_in_it(self):
        """Bug: Gson writes "=" as \\u003d, .NET a quotation mark as \\u0022, Go "<" as \\u003c and Python a curly
        quotation mark as \\u201c. Each ends in a letter or a digit, so no key after it was found."""
        for mark in ("\\u003d", "\\u0022", "\\u003c", "\\u201c", "\\u0026", "\\\\u003d"):
            for kind, keys in key_samples().items():
                with self.subTest(kind=kind, mark=mark):
                    self.one(f"x{mark}{keys[0]}{mark} y", keys[0], kind)
            aws = rand(40)
            self.one(f"aws_secret_access_key{mark}{aws} {mark}", aws, "aws_secret_access_key")
        aws = rand(20) + "+" + rand(19)
        self.one("AWS_SECRET_ACCESS_KEY=" + aws.replace("+", "\\u002B") + " y", aws[:20], "aws_secret_access_key",
                 "AWS_SECRET_ACCESS_KEY=[REDACTED:aws_secret_access_key] y")

    def test_values_between_nul_characters_are_still_found(self):
        """/proc/<pid>/environ has a NUL after each value: the search without control characters joins them, so the
        text as it stands is searched too."""
        gh, aws = "ghp_" + rand(36), rand(40)
        self.assertEqual(hub.redact_unregistered_secrets(f"A=1\0T={gh}\0AWS_SECRET_ACCESS_KEY={aws}\0HOME=/root")[1],
                         (("aws_secret_access_key", 1), ("github_token", 1)))

    def test_the_secret_beside_its_access_key_id(self):
        """Bug: the console's CSV file, the CLI's text output and "id:secret" lost the ID and kept the secret."""
        for form in ("Access key ID,Secret access key\n{},{}\n", "curl --user {}:{} https://x",
                     "ACCESSKEY\t{}\t{}\tActive", "{} / {}", '["{}", "{}"]', "ACCESSKEY\\t{}\\t{}\\tActive"):
            key, aws = "AKIA" + rand(16, B32), rand(40, B64)
            clean, summary = hub.redact_unregistered_secrets(form.format(key, aws))
            self.assertEqual([aws in clean, key in clean], [False, False], form)
            self.assertLessEqual({"aws_secret_access_key"}, {kind for kind, _ in summary}, form)
        sha = hashlib.sha1(b"c").hexdigest()                                                    # and no commit goes
        self.assertIn(sha, hub.redact_unregistered_secrets("AKIA" + rand(16, B32) + f", {sha}")[0])

    def test_a_private_key_that_lost_its_header(self):
        """Bug: `tail` of a key file leaves the key's lines and its END line."""
        for name in ("", "RSA ", "OPENSSH "):
            lines = pem(name).split("\n")
            for form in ("\n", "\r\n", "\\n"):
                text = f"the end was:{form}{form.join(lines[3:])}{form}more"
                self.assertEqual(hub.redact_unregistered_secrets(text),
                                 (f"the end was:{form}[REDACTED:private_key]{form}more", (("private_key", 1),)))
        end = "-----END PRIVATE " + "KEY-----"
        for text in (f"The file ends with {end}.", f"Look for:\n{end}", f"a_long_name_of_a_function_here\n{end}",
                     end * 3):
            self.assertEqual(hub.redact_unregistered_secrets(text), (text, ()))

    def test_each_character_that_the_hub_takes_out_on_the_way_to_an_agent_hides_no_key(self):
        """The set is hidden.py's own: a character that it gets later is one here too. A plain character inside a key
        ends it, as in every text."""
        key = "ghp_" + rand(36)
        for point in sorted(hidden.INVISIBLE):
            split = key[:20] + chr(point) + key[20:]
            self.assertEqual(hub.redact_unregistered_secrets(split)[0], "[REDACTED:github_token]", hex(point))
        for plain in " \n\t\r\u00e9\u2022\u4e2d":
            split = key[:20] + plain + key[20:]
            self.assertEqual(hub.redact_unregistered_secrets(split), (split, ()), hex(ord(plain)))


class PatternLeaves(unittest.TestCase):
    """What an agent writes all day and is no secret. Each of these redacted is a lesson that lost its point."""

    def assert_clean(self, text):
        self.assertEqual(hub.redact_unregistered_secrets(text), (text, ()))

    def test_hashes_ids_and_references(self):
        sha1, sha256 = hashlib.sha1(b"a").hexdigest(), hashlib.sha256(b"a").hexdigest()
        for text in (f"Fixed in {sha1}.", sha256, f"sha256:{sha256}", f"image@sha256:{sha256}", sha1.upper(),
                     f"aws_secret_access_key rotated in commit {sha1}", f"AWS_SECRET_ACCESS_KEY={sha1}",
                     str(uuid.UUID(int=7 ** 40)), f"bws://{uuid.UUID(int=7 ** 41)}",
                     f"AWS_SECRET_ACCESS_KEY=bws://{uuid.UUID(int=7 ** 42)}", "sealed:123", "T-13640 closed R-57/C-12",
                     f"postgres://app:bws://{uuid.UUID(int=7 ** 43)}@db/x", "postgres://app:sealed:123@db/x",
                     "[Registered login removed]", "[REDACTED:jwt]", "postgres://a:[REDACTED:url_password]@db",
                     "[withheld]", "M-2123, Q-7, D-44, G-5, AM-17315, B-647 and TR-120 are open", f"fleet/c12/{sha1[:9]}",
                     f"Fleet-Task: T-15584\nFleet-Outside-Reads: 1\ntree {sha1}\nparent {sha1}",
                     ":".join(sha256[n:n + 2].upper() for n in range(0, 64, 2)),            # a certificate's print
                     ":".join(sha1[n:n + 2] for n in range(0, 32, 2)), "sha512-" + rand(86, B64) + "=="):
            with self.subTest(text=text):
                self.assert_clean(text)

    def test_public_keys_and_certificates(self):
        body = "\n".join("MIIB" + rand(60, B64) for _ in range(12))
        for text in ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + rand(43, B64) + " deploy@acme",
                     "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ" + rand(500, B64) + "== me@host",
                     f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----",
                     f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----",
                     f"-----BEGIN RSA PUBLIC KEY-----\n{body}\n-----END RSA PUBLIC KEY-----",
                     f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{body}\n-----END PGP PUBLIC KEY BLOCK-----",
                     f"-----BEGIN CERTIFICATE REQUEST-----\n{body}\n-----END CERTIFICATE REQUEST-----",
                     "SHA256:" + rand(43, B64)):
            with self.subTest(text=text[:40]):
                self.assert_clean(text)
                self.assertEqual(hub.find_high_entropy_candidates(text), [])

    def test_a_private_key_that_is_only_named(self):
        """Bug: a lesson that names the header loses each word after it, because no END line follows."""
        head, tail = "-----BEGIN PRIVATE " + "KEY-----", "-----END PRIVATE " + "KEY-----"
        for text in (f"The file must start with {head} and end with {tail}. Check both with grep.",
                     f"Never paste {head} in a note. Run scripts/RotateDeployKeyNow2026AndCheckEachHostTwice after it.",
                     f"{head}\n...\n{tail}", f"{head}\n<your key>\n{tail}", f"grep -c '{head}' key.pem", head):
            with self.subTest(text=text):
                self.assert_clean(text)

    def test_documentation_values_and_test_keys(self):
        for text in ("AKIA" + "IOSFODNN7EXAMPLE", "AKIA" + "I44QH8DHBEXAMPLE", "ghp_" + "0" * 36, "ghp_" + "x" * 36,
                     "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
                     "sk_" + "test_" + rand(24), "pk_" + "live_" + rand(24), "pk_" + "test_" + rand(24),
                     "sk-" + "ant-api03-your-key-goes-here-please", "sk-" + "proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                     "https://hooks.slack" + ".com/services/T00000000/B00000000/" + "X" * 24,
                     "xoxb-" + "your-bot-token-goes-here-1", "AIza" + "x" * 35, "AKIA" + "ABCDEFGHIJKLMNOP",
                     "npm_" + "config_registry", "GITHUB_TOKEN=ghp_...", "a token starts with ghp_ or github_pat_"):
            with self.subTest(text=text[:24]):
                self.assert_clean(text)

    def test_names_that_begin_like_a_key(self):
        for text in ("sk-fading-circle-container-large-with-many-words", "class=\"sk-chasing-dot sk-circle12 sk-child\"",
                     "task-ant-colony-optimisation-of-Routes-2026-v2", "ask-proj-Alpha-2026-notes-and-followups-list",
                     "risk_live_dashboards2026Overview", "ghs_the_name_of_a_long_function_in_a_program_that_we_run",
                     "github_pat_token_rotation_runbook_for_the_whole_fleet", "MSG.sendgrid.transactional.templates",
                     "pypi-publish-action-for-each-release-of-the-package-on-main", "FAKIA" + rand(15, B32),
                     "disk-" + rand(48), "hf_transfer_enabled_for_each_download_of_a_model", "xai-grok-runner-for-Acme-2026",
                     "gsk_live_dashboard_of_2026_with_long_names", "shelf_" + rand(34), "glpat-token-of-the-build-agent",
                     "tvly-search-tool-for-the-research-agent", "maxai-" + rand(80),
                     "sb_secret_rotation_runbook_of_the_fleet", "the xoxo-bot-of-the-team-answers-in-2-minutes"):
            with self.subTest(text=text):
                self.assert_clean(text)

    def test_dotted_strings_that_are_no_signed_token(self):
        self.assertEqual(hub.redact_unregistered_secrets(jwt())[1], (("jwt", 1),))
        for text in ("eyJ" + rand(30) + ".eyJ" + rand(30) + "." + rand(43),               # a header that is no JSON
                     b64url({"typ": "JWT", "kid": "abc"}) + "." + b64url({"a": 1}) + "." + rand(43),      # no method
                     b64url({"alg": "none"}) + "." + b64url({"sub": "ab"}) + "." + rand(43),
                     b64url(["alg", "HS256", "typ"]) + "." + b64url({"a": 1}) + "." + rand(43),
                     "com.acme.founderizer.services.notifications.v2", "eyJ.eyJ.eyJ",
                     b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "1234567890", "name": "John Doe"}) +
                     "." + rand(43),
                     jwt(payload={"iss": "supabase", "ref": "acme", "role": "anon"})):      # public by its design
            with self.subTest(text=text[:16]):
                self.assert_clean(text)
        self.assertEqual(hub.redact_unregistered_secrets(jwt(payload={"iss": "supabase", "role": "service_role"}))[1],
                         (("jwt", 1),))

    def test_addresses_without_a_password(self):
        for text in ("https://founderizer.com/docs?x=1#top", "http://localhost:8080/path@x", "postgres://db:5432/shop",
                     "postgres://app@db:5432/shop", "redis://localhost:6379/0", "https://medium.com/@acme/post:12",
                     "ssh://git@github.com:22/acme/web", "git@github.com:acme/web.git", "http://[::1]:8080/a@b",
                     "https://example.com:443/?email=a@b.io", "mailto:ana@acme.io", "at 10:30 ask ana@acme.io"):
            with self.subTest(text=text):
                self.assert_clean(text)

    def test_addresses_with_a_placeholder_password(self):
        for pw in ("pass", "password", "PASSWORD", "passwd", "secret", "changeme", "<password>", "<...>", "***", "****",
                   "xxxxxx", "XXXXXXXX", "...", "\u2026", "$DB_PASSWORD", "${DB_PASSWORD}", "$(cat pw)", "{password}",
                   "{{ db_password }}", "%s", "%(password)s", "your-password", "YOUR_PASSWORD", "mypassword",
                   "postgres", "[password]", "[REDACTED]", "redacted", "x-oauth-basic", "#{password}", "([^@]+)",
                   "$db_password", "$pw", "PASSWORD_HERE", "REDIS_PASSWORD"):
            for scheme in ("postgres", "mysql", "redis", "mongodb+srv", "amqp", "https"):
                with self.subTest(pw=pw, scheme=scheme):
                    self.assert_clean(f"{scheme}://user:{pw}@host/db")
        self.assert_clean("amqp://guest:guest@localhost:5672")
        self.assert_clean("postgres://shopuser:shopuser@localhost/shop")
        for pw in ("mypaSs9wQ2", "theK9wQ2x", "dbX7w2Kq9", "passW0rds-R1ver", "$ab9wQ2x", "QWERTZUI", "AB_9wQ2x",
                   "KQZWX_"):                                                        # and a real one that begins so is
            self.assertEqual(hub.redact_unregistered_secrets(f"postgres://u:{pw}@db")[1], (("url_password", 1),), pw)

    def test_no_telegram_token(self):
        for text in (f"build 1766480000:{rand(35)}", f"1.2.3.4:12345678:AA{rand(33)}", f"12345678901:AA{rand(33)}",
                     f"123456789:AA{rand(40)}", "123456789:" + "A" * 35, "port 12345678:8080"):
            with self.subTest(text=text[:20]):
                self.assert_clean(text)

    def test_markdown_code_and_ordinary_lessons(self):
        fixture = base64.b64encode(b"fixture bytes of a test, not a key" * 6).decode()
        for text in ("```bash\nexport GITHUB_TOKEN=$(gh auth token)\nnpm publish --access public\n```",
                     "```python\nkey = os.environ['ANTHROPIC_API_KEY']\nassert key.startswith('sk-ant-')\n```",
                     f"FIXTURE = '{fixture}'", f"![logo](data:image/png;base64,{fixture})",
                     "data:image/png;base64," + base64.b64encode(KEY_RND.randbytes(30_000)).decode(),
                     "data:image/jpeg;base64," + base64.encodebytes(KEY_RND.randbytes(30_000)).decode(),
                     "The smoke test of acme/web is `npm run smoke`. It needs AWS_SECRET_ACCESS_KEY in the environment.",
                     "Set DATABASE_URL to postgres://<user>:<password>@<host>/<db>.",
                     "The Cloudflare API token needs Zone:DNS:Edit. Ask Felix for the name of the login in the vault.",
                     "Stripe answers 401 when the key starts with sk_test_ and the account is live.",
                     "", None, " ", "\n" * 50):
            with self.subTest(text=str(text)[:40]):
                self.assertEqual(hub.redact_unregistered_secrets(text), (text or "", ()))


class PatternAnyText(unittest.TestCase):

    def test_a_mix_of_parts_never_fails_and_a_second_call_changes_nothing(self):
        """3,000 texts of random parts: keys, parts of keys, delimiters, wide characters and halves of a pair. Bugs: an
        exception stops an agent's write; a marker makes a new find with the words beside it; finds that overlap."""
        pick = random.Random(5)
        keys = [key for keys in key_samples().values() for key in keys] + [text for _, text, _ in keys_in_context()]
        parts = keys + [key[:len(key) // 2] for key in keys] + list(HARD_UNITS.values()) + [
            " ", "\n", "\\n", "\\", '"', "'", ":", "@", "/", "=", ".", "-", "_", "a", "7", "\u00e9", "\U0001F600", "\ud83d",
            "\u200b", "\x00", "-----END PRIVATE " + "KEY-----", "[REDACTED:jwt]", "bws://", "postgres://u:", "bot"]
        for n in range(3000):
            glue = " " if n % 2 else ""
            text = glue.join(pick.choice(parts) for _ in range(pick.randint(1, 14)))
            matches = hub.scan_unregistered_secrets(text)
            self.assertTrue(all(0 <= m.start < m.end <= len(text) and m.kind in hub.PATTERN_KINDS for m in matches), n)
            self.assertTrue(all(a.end <= b.start for a, b in zip(matches, matches[1:])), n)
            clean, summary = hub.redact_unregistered_secrets(text)
            self.assertEqual(sum(count for _, count in summary), len(matches), n)
            again = hub.redact_unregistered_secrets(clean)
            if glue:                            # glued to each other, one key's marker can give the next its boundary
                self.assertEqual(again, (clean, ()), n)
            hub.find_high_entropy_candidates(text)


class PatternSaysNoKey(unittest.TestCase):
    """No output of the module holds a part of a found value."""

    def parts(self, value, least=6):
        """Each window of `least` characters of a value: one of them in an output is a leak."""
        return {value[i:i + least] for i in range(len(value) - least + 1)}

    def test_matches_and_summaries_hold_the_kind_and_numbers_only(self):
        for kind, keys in key_samples().items():
            text = f"before {keys[0]} after"
            matches = hub.scan_unregistered_secrets(text)
            _, summary = hub.redact_unregistered_secrets(text)
            self.assertEqual([tuple(m) for m in matches], [(kind, 7, 7 + len(keys[0]))])
            self.assertEqual(summary, ((kind, 1),))
            for said in (repr(matches), str(matches), repr(summary), json.dumps(summary)):
                self.assertFalse(any(part in said for part in self.parts(keys[0])), kind)
        for candidate in hub.find_high_entropy_candidates("x " + rand(40)):
            self.assertEqual([type(v) for v in candidate], [int, int, float])

    def test_a_text_that_is_too_long_is_refused_and_not_quoted(self):
        text = "ghp_" + rand(36) + "x" * hub.MAX_SCAN_CHARS
        for fn in (hub.scan_unregistered_secrets, hub.redact_unregistered_secrets, hub.find_high_entropy_candidates):
            with self.assertRaises(hub.ScanTooLong) as said:
                fn(text)
            self.assertNotIn("ghp_", str(said.exception))
        self.assertEqual(len(hub.scan_unregistered_secrets("ghp_" + rand(36) + " " * (hub.MAX_SCAN_CHARS - 40))), 1)


class PatternGuess(unittest.TestCase):

    def test_a_random_run_is_a_candidate_and_is_never_redacted(self):
        for run in (rand(40), rand(43, B64URL), rand(64, B64)):
            text = f"The value {run} came back."
            found = hub.find_high_entropy_candidates(text)
            self.assertEqual([(text[c.start:c.end] == run, c.bits >= hub.ENTROPY_BITS) for c in found], [(True, True)])
            self.assertEqual(hub.redact_unregistered_secrets(text), (text, ()))

    def test_what_is_left_out(self):
        sha1, sha256 = hashlib.sha1(b"b").hexdigest(), hashlib.sha256(b"b").hexdigest()
        mixed = "0a1B2c3D4e5F6A7b8C9d0E1f" * 3              # hex in capitals and small letters: 4.4 bits
        self.assertGreater(hub._entropy_bits(mixed), hub.ENTROPY_BITS)
        for text in (sha1, sha256, sha1.upper(), mixed, str(uuid.UUID(int=5 ** 50)), f"bws://{uuid.UUID(int=5 ** 51)}",
                     f"https://acme.io/a/{rand(40)}", "sealed:" + "1234567" * 4, f"/Users/ana/dev/{rand(12)}/{rand(20)}",
                     "~/dev/Founderizer-Core2/hub/owner_knowledge.py", "app/windows/Founderizer.Core/KeyInText2026.cs",
                     "sha256-" + rand(43, B64) + "=", "SHA256:" + rand(43, B64), "ssh-ed25519 AAAAC3NzaC1" + rand(57, B64),
                     "NEXT_PUBLIC_SUPABASE_PROJECT_URL_2026", "test_the_words_around_a_find_stay_v2_Again",
                     "a" * 200, "AbC1" * 40, f"-----BEGIN CERTIFICATE-----\n{rand(64, B64)}\n-----END CERTIFICATE-----"):
            with self.subTest(text=text[:30]):
                self.assertEqual(hub.find_high_entropy_candidates(text), [])


class PatternSpeed(unittest.TestCase):
    """The hub is one process, and a slow pattern stops each of its calls. The times are this thread's own CPU time, the
    best of 3 runs, so that another program of the machine does not count. The slowest text here took 9 ms on a small
    server; the bound is 100 ms, so that it holds on a slow one, and the growth is what shows a slow pattern."""

    def test_no_hard_text_of_100_kb_is_slow(self):
        texts = hard_texts()
        self.assertTrue(all(len(text) == 100_000 for text in texts.values()))
        hub.redact_unregistered_secrets("warm")
        took = {name: min(timed(hub.redact_unregistered_secrets, text) for _ in range(3)) * 1000
                for name, text in texts.items()}
        self.assertLess(max(took.values()), 100, took)

    def test_the_entropy_detector_is_not_slow_either(self):
        texts = hard_texts()
        took = {name: min(timed(hub.find_high_entropy_candidates, text) for _ in range(3)) * 1000
                for name, text in texts.items()}
        self.assertLess(max(took.values()), 100, took)

    def test_the_time_grows_with_the_length_and_not_faster(self):
        """A text of 4 times the length takes about 4 times as long. A quadratic pattern takes 16 times as long."""
        for name, unit in HARD_UNITS.items():
            with self.subTest(text=name):
                self.assertLess(growth(lambda size, unit=unit: fill(unit, size)), 9)

    def test_disguised_hard_texts(self):
        """Texts that are scanned twice, long paths, and addresses that each read on to an "@" far away, the slowest
        text that a review of the patterns found."""
        units = {"escapes only": "\\u003d", "invisible only": "\u200b", "a key in pieces": "g\u200bh\u200bp\u200b_\u200ba",
                 "escapes and starts": "\\u003dghp_", "END lines": "-----END PRIVATE " + "KEY-----\n",
                 "END lines with a line": "MIIEabcdefghABCDEFGH\n-----END PRIVATE " + "KEY-----\n",
                 "lines and no END": "MIIEabcdefghABCDEFGH\n", "IDs": "AKIA" + "BCDEFGHJKLMNPQRS" + ",",
                 "a name and a bracket": "aws_secret_access_key [", "one path": "a/." * 170 + "!! ",
                 "addresses before one @": "x://:x" * 63 + "@ "}
        for name, unit in units.items():
            with self.subTest(text=name):
                for fn in (hub.redact_unregistered_secrets, hub.find_high_entropy_candidates):
                    took = min(timed(fn, fill(unit)) for _ in range(3)) * 1000
                    self.assertLess(took, 500, fn.__name__)                              # each one, for 100 KB
                self.assertLess(growth(lambda size, unit=unit: fill(unit, size)), 9)

    def test_an_ordinary_field_costs_little(self):
        text = "The deploy of acme/web needs the pool, and the smoke test is `npm run smoke`. " * 840       # 64 KiB
        took = min(timed(hub.redact_unregistered_secrets, text) for _ in range(3)) * 1000
        self.assertLess(took, 10)


if __name__ == "__main__":
    unittest.main()
