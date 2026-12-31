# hub/db.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one namespace
# of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds the imports of the hub; its
# lock (TeamLock) and request context; the state from one moment; the long waits' wake-up; the apps' change signal; the
# database (DB, q, transaction); an agent by its name or by its role.


import argparse
import base64
import builtins
import codecs
import collections
import contextlib
import datetime
import dis
import errno
import fcntl
import functools
import hashlib
import hmac
import html
import html.parser
import http.client
import inspect
import io
import ipaddress
import json
import math
import os
import platform
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import socketserver
import sqlite3
import stat
import struct
import subprocess
import sys
import threading
import time
import traceback
import unicodedata
import bisect
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from usage import IDENTITY_CHANGED, IDENTITY_ERRORS, READING_AHEAD, SCREEN_RUNTIME, SIGN_IN_REQUIRED, local_model, \
    validate_usage
from lifecycle import EDITABLE_FACTS, TOKEN_KINDS, facts_now, token_price     # AUTONOMY.md P8, P10: lane L7
from threads import page_read_record, page_tool_title
from vault import owner_signed_twice      # owner feature door_calls: a phone's yes, as the door checks it
from vault import DOOR_TARGET             # R06: the name of a door target, as the central vault pins it
from vault import canonical as vault_canonical, owner_key as vault_owner_key, owner_signed     # F17's SP1: the form of
                                          # a server-made's key and text
# R14: the tags of the logins, as the central vault makes them, and the marks of a text that find them
from vault import SCAN_DOTS, SCAN_FIX, SCAN_KEY, SCAN_MARKS, SCAN_SHIFTS, SCAN_SOUND, SCAN_TAGGED_LEAST, \
    SCAN_TAGS_MOST, SCAN_VERSION, SCAN_WINDOW, scan_key_id, scan_low, scan_marks, scan_mixed, scan_table, scan_tag
import wakeups
import cloud_hub            # Track B · B1: Founderizer Cloud Hub CA, Unix-socket auth & atomic revocation sync
from desktop import Frames
import atrest       # the cipher that seals the hub's Google file at rest (UI-API.md 1.202)
import google
from google import extract_addresses as google_extract_addresses, is_automatic_mail as google_is_automatic_mail
import hidden       # hidden characters at the hub's exits (strip_hidden); the helper's hook reads the same rule
try:
    import door_targets  # the door's rules of this code, never the ones that a release puts beside it before the restart
except FileNotFoundError:   # a copy of the kit's top files with no host/ folder (a test's seed): it loads them later
    pass
try:
    import thread_door  # the repository calls of a narrowed conversation, of this code too (it imports door_targets)
except FileNotFoundError:   # the same copy: thread_door imports door_targets, which reads host/
    pass
import customer_actions     # D143: the pure parts of a customer action (its form, matcher, hash, request and check)
import canvas_assistant     # Living Company Canvas assistant: typed proposals, secret guard, safe website hints
import diagnostics  # the lane "Bug reports": the hub's own faults and refused calls, with no words
import errorreports  # the lane "Error reports": the day's report of them, while the owner has turned it on
import mcp
import oauth_server     # the connected apps' own OAuth server: its pure parts (the MCP address build spec)
import push
import refusal_words     # a refusal's code and names: the table of its words, and the answer of an exception
import page_names       # the one name rule of an agent artifact's files (fleet.collect_page reads it too)
from refusal_words import refusal_body
import releases
from lifecycle import (APP_SERVER, APP_SERVER_RUNTIME, DEPLOY_APP_NOTE, GITHUB_TOKEN, MCP_LIMIT, MCP_NAME,
                       REPO_ACCESS, REPO_NAME, REUSE_SETTINGS, RUNTIMES, RUNTIME_RESULTS, SWITCH_RUNTIMES, TOOL_CATALOG,
                       app_server_task, mcp_server, mcp_variable, no_sign_in, reuse_value, runtime_fact,
                       runtimes_with, shown_name, switch_target, switch_target_blockers, switch_targets,
                       tool_catalog, tool_needs)
from lifecycle import SKILL_FILE, SKILL_NAME, SKILLS, skill_front, skill_rows, skills_text   # design v4 D: agents' skills
from lifecycle import SKILL_GIFT_LOG, SKILL_GIFT_MAIL, SKILL_GIFT_TRAILER, skill_gift_marks  # one rule of gifts
from lifecycle import CONFIG_FILES, floor_path, keep_floor, may_take    # DevOps plan 0.1: the check of every move
from lifecycle import CONFIG_PLACES, COPY_KEY_NAME, COPY_KEY_NAMES   # the names of a copy's key (Door and security)
from lifecycle import VAULT_CHROME     # a Mac's word of what stops its vault in Chrome (desktop_status)
from lifecycle import KEY_SUFFIXES, SCREEN_COMMANDS, key_env, start_form    # DevOps plan 0.2: data stops being code
from lifecycle import BRIDGE_HOST, ORG_NAME     # a Mac's Claude account for its extension's link (desktop_account)
from usage import safe_email
import lifecycle
import acp_programs     # the AI providers build, D31: an ACP session's words for its tools (acp_tool_words)

DESKTOP = Frames()

SUPPORTED_PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
TERMINAL = ("completed", "failed", "rejected", "canceled")


class Left(Exception):
    """The agent that a request works for is no longer in the fleet: the owner deleted or renamed it while the request
    ran. The request ends as every call of a name that no agent has, with 404 (Handler.gone)."""


class TeamLock:
    """LOCK: the reentrant lock of the hub's records, with one rule of its own. A request that works for one agent
    (Handler.works_for) takes it only while that agent is in the fleet; else the take raises Left.

    A delete and a rename hold the lock for their whole commit, and a call of that agent that was under way waits for
    it. After the wait, the call went on for a name that was gone: it read `agents()[name]`, a KeyError that the route
    answered as an error of the hub's own, and where no such read stood in its way it wrote. On 10 November 2026 a
    tool list brought back the count of its window, a search of the history its mark, and a helper's limit report a
    usage-limit hold, each one after the delete had taken that agent's rows, for an agent added again under the name
    to inherit. What the call wrote before the command stays as the command left it: a delete took it, and a rename
    moved it to the new name. So a route whose answer must follow its write has no take of the lock between the two
    (helper_key). Every write needs the lock, and a delete and a rename hold it from their first step to the new team,
    so the rule is held here and not by each route: the name is looked up each time the thread takes the lock from
    outside, and neither command can take it away while the thread holds the lock. A take from inside, by a thread
    that holds the lock, is not asked again."""
    def __init__(self):
        self.lock = threading.RLock()
        self.waiting = 0                    # the threads that wait for the lock now (give_way)
        self.count_lock = threading.Lock()  # held only while `waiting` changes
        self.freed = 0.0                    # the monotonic time of the last release that freed it (WatchdogPinger)
        self.depth = 0                      # this hold's takes through this object, changed only by its holder
        self.holder = None                  # the Thread that holds it from outside now, for a stall's record
        self.waiters = set()                # the idents of the threads that wait for it now, under count_lock

    def acquire(self, blocking=True, timeout=-1):
        agent = CALL.agent
        if agent is None or self.lock._is_owned():      # no request of one agent, or a take from inside
            return self.take(blocking, timeout)
        if not self.take(blocking, timeout):
            return False
        if agent not in agents():
            self.release()
            raise Left(agent)
        return True

    def take(self, blocking, timeout):
        """The take of the lock itself, counted in `waiting` while it waits: a free lock is taken at once."""
        if self.lock.acquire(False):
            return self.taken()
        if not blocking:
            return False
        me = threading.get_ident()
        with self.count_lock:
            self.waiting += 1
            self.waiters.add(me)
        try:
            return self.lock.acquire(True, timeout) and self.taken()
        finally:
            with self.count_lock:
                self.waiting -= 1
                self.waiters.discard(me)

    def taken(self):
        """After a take: the outer take names its thread as the holder (held_by). A take from inside only counts, so
        an uncontended take makes no object of its own and asks no thread's name."""
        self.depth += 1
        if self.depth == 1:
            self.holder = threading.current_thread()
        return True

    def held_by(self):
        """For the stall watch (diagnostics.Watch): the ident of the thread that holds the lock through this object
        now, or None, and the idents of the threads that wait for it. A take of LOCK.lock itself (kit.py, doors.py)
        names no holder. Read without a lock: a holder that just let go can still be named."""
        holder = self.holder
        with self.count_lock:
            waiters = frozenset(self.waiters)
        return (holder.ident if holder is not None else None), waiters

    def give_way(self, most):
        """For a thread that holds no lock and takes it again soon, such as the timers' pass between two of its steps
        (tick): the threads that wait for the lock now take it first, for at most `most` seconds. A thread that let go
        of a lock can take it again before a thread that waited for it wakes, and so on at each step of the pass, so
        that a tool call waited for the whole pass all the same."""
        time.sleep(0)
        if self.waiting:
            deadline = time.monotonic() + most
            while self.waiting and time.monotonic() < deadline:
                time.sleep(0.0002)

    def release(self):
        if self.depth > 0 and self.lock._is_owned():    # its holder clears its name before another can take it
            self.depth -= 1
            if self.depth == 0:
                self.holder = None
        self.lock.release()
        if not self.lock._is_owned():       # a release from inside frees nothing: no progress
            self.freed = time.monotonic()

    __enter__ = acquire

    def __exit__(self, *exc):
        self.release()

    def _is_owned(self):
        return self.lock._is_owned()


class Call(threading.local):
    """What a thread knows of the request that it serves now: the session of a tool call (context), the agent that the
    request works for (agent, see TeamLock), the Drive folder that a grant_access call gives, as its account read
    it before LOCK (folder, see grant_folder_ahead), and the answer of the MCP server that an add_mcp_server call
    saves, as the hub asked it before LOCK (mcp, see manager_mcp_ahead), and the store of a request_secret, as the
    door read it before LOCK (store, see store_request_ahead), and the artifact and the file of it that a page_data or
    a read_page asks for, as they were read before LOCK (pages and page_file, see page_looks_ahead). None, or {}, for a
    thread that serves no such request."""
    context = None
    agent = None
    folder = None
    mcp = None
    store = None
    pages = {}              # {id: PageLook}, never changed in place
    page_file = None
    heads = ()              # the conversations whose words this tool call's answer gives (conversation_head)
    hand = None             # the hand of the owner command whose act runs now (command_run, command_actor)
    mail_kept = False       # P2 piece 2: this mail send is the repeat of one whose receipt is kept (mail_send_kept)
    credential = None       # R20: the SHA-256 of the MCP session's credential, for its capability packs (session_packs)
    patterns = None         # B-647: {kind: how many} of the keys in this tool call's memory fields (pattern_clean)


CALL = Call()
LOCK = TeamLock()
diagnostics.lock_reader(LOCK.held_by)    # a busy stall names the code that held LOCK (Hub core, W1-5)
TX = threading.local()          # transactions this thread has open, for in_transaction's guard
DB = None
TEAM = {}
CFG = {}

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, title TEXT, details TEXT, done_when TEXT,
  needs TEXT, goal TEXT, owner TEXT, requester TEXT, state TEXT, follows INTEGER, created REAL,
  started REAL, last_activity REAL, last_tool TEXT, nudge_level INTEGER DEFAULT 0, outcome TEXT,
  what TEXT, where_ TEXT, how TEXT, delivered REAL, accepted INTEGER, check_note TEXT,
  restarts INTEGER DEFAULT 0, stop_sent INTEGER DEFAULT 0, missing_since REAL, waiting_on TEXT,
  attempt INTEGER DEFAULT 1, case_id TEXT, checked_at REAL);
-- see_earlier_work mine=true and the start text both read the tasks of one owner, and the follow-up chain is
-- what says whether a fix is a fix or a loop. Both columns are of the table above, so these belong here and not
-- in migrate(), which is for an index on a column migrate() itself adds.
CREATE INDEX IF NOT EXISTS task_owner_state ON tasks(owner, state, id);
CREATE INDEX IF NOT EXISTS task_follows ON tasks(follows) WHERE follows IS NOT NULL;
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, task INTEGER, agent TEXT, ts REAL, text TEXT);
CREATE TABLE IF NOT EXISTS questions(id INTEGER PRIMARY KEY, task INTEGER, asker TEXT, requester TEXT,
  text TEXT, asked REAL, answer TEXT, answered REAL, waiting INTEGER DEFAULT 0, nudged INTEGER DEFAULT 0,
  assumed TEXT);
CREATE INDEX IF NOT EXISTS question_asker ON questions(asker, asked);
-- What an agent says upward without stopping its task (report_up), and what its requester decided about it
-- (decide_report). severity is what the sender asked for; delivered is what the hub priced it at. collapsed_into
-- names the report this one says the same thing as, so three agents finding one thing are one line for the receiver
-- and still three rows, each with its own answer back to its own sender.
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, from_agent TEXT NOT NULL, from_task INTEGER,
  to_agent TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL, about TEXT, severity TEXT NOT NULL,
  delivered TEXT NOT NULL, created REAL NOT NULL, request_id TEXT NOT NULL, event_id INTEGER,
  collapsed_into INTEGER, repeats INTEGER NOT NULL DEFAULT 0,
  decided REAL, decided_by TEXT, decision TEXT, note TEXT, became_task INTEGER, feedback_shown REAL,
  UNIQUE(from_agent, request_id));
CREATE INDEX IF NOT EXISTS report_open ON reports(to_agent, decided, id);
CREATE INDEX IF NOT EXISTS report_from ON reports(from_agent, id);
-- Standing items (AUTONOMY.md P3): a lasting wish that steers an agent from then on, an instruction or a target. agent
-- holds it, for itself (scope agent) or for every agent of its team as well (scope team). author is an agent
-- (author_kind agent), 'owner' (owner) or 'P-<id>' (person); message is the message its words are part of: the owner's
-- event (M-), an agent message (AM-) or a conversation message (CM-), by author_kind. A target also has its measure,
-- number, due, how, the wake-up rule of the check that measures it and its newest progress. ended_by is who asked
-- for the end: 'owner', 'P-<id>' or an agent.
-- only_for: the agents that a team item names, a JSON list of names, or NULL for one that is for its whole team.
CREATE TABLE IF NOT EXISTS standing(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, scope TEXT NOT NULL, kind TEXT NOT NULL,
  words TEXT NOT NULL, measure TEXT, number REAL, due REAL, how TEXT, "check" INTEGER, progress REAL,
  author_kind TEXT NOT NULL, author TEXT NOT NULL, conversation INTEGER, message INTEGER, created REAL NOT NULL,
  ended REAL, ended_by TEXT, ended_why TEXT, only_for TEXT,
  -- a KPI (kind 'kpi', lanes/agent-kpis.md): its parent's fields, its link to a check, and the hub's state of it
  name TEXT, direction TEXT, unit TEXT, window_days INTEGER, metric TEXT, linked_at REAL, agent_part TEXT,
  setup_task INTEGER, kpi_state TEXT, state_since REAL, off_task INTEGER, parent_task INTEGER, parent_event INTEGER,
  judge_after REAL, measured_by TEXT, link_digest TEXT, source TEXT);
CREATE INDEX IF NOT EXISTS standing_of ON standing(agent, ended, id);
-- a KPI's values, one for each day of the fleet's time zone (the newest of the day), and who changed it, when
CREATE TABLE IF NOT EXISTS kpi_points(item INTEGER NOT NULL, day TEXT NOT NULL, value REAL NOT NULL, at REAL NOT NULL,
  source TEXT NOT NULL, backfill INTEGER NOT NULL DEFAULT 0, recorded REAL, PRIMARY KEY(item, day));
CREATE TABLE IF NOT EXISTS kpi_changes(id INTEGER PRIMARY KEY, item INTEGER NOT NULL, at REAL NOT NULL, by TEXT NOT NULL,
  words TEXT NOT NULL, outside_reads INTEGER, fields TEXT, asked_by TEXT);
CREATE INDEX IF NOT EXISTS kpi_changes_of ON kpi_changes(item, at);
CREATE TABLE IF NOT EXISTS prompts(id INTEGER PRIMARY KEY, task INTEGER, agent TEXT, tool TEXT, input TEXT,
  key TEXT, created REAL, decision TEXT, reason TEXT, decided REAL, by TEXT);
CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY, agent TEXT, tool TEXT, key TEXT, input TEXT, decision TEXT);
CREATE TABLE IF NOT EXISTS needs(id INTEGER PRIMARY KEY, title TEXT, why TEXT, todo TEXT, raised REAL,
  by TEXT, answer TEXT, answered REAL);
-- owner feature need_talk: the owner's questions on one Needs-you item and the manager's replies, before the answer.
-- request_id is the owner's, so a resent question is one row. id is the number by which a reply names the owner's
-- message (reply_target), so none is given twice: unused_id("need_talk").
CREATE TABLE IF NOT EXISTS need_talk(id INTEGER PRIMARY KEY, need INTEGER NOT NULL, ts REAL NOT NULL,
  who TEXT NOT NULL, text TEXT NOT NULL, request_id TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, agent TEXT, kind TEXT, task INTEGER, text TEXT,
  created REAL, extra TEXT, read_at REAL, helper_ack REAL, handed REAL, signalled REAL);
-- "Come back to this at this time", for any agent. agent is who set it and who the hub brings it back to;
-- task is the work it brings back, and while it waits that task is parked: no nudge and no new session.
CREATE TABLE IF NOT EXISTS reminders(id INTEGER PRIMARY KEY, due REAL, note TEXT, done INTEGER DEFAULT 0,
  agent TEXT, task INTEGER, created REAL, fired REAL, goal INTEGER);
CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, key TEXT, text TEXT, ts REAL, ua TEXT);
CREATE TABLE IF NOT EXISTS sealed(id INTEGER PRIMARY KEY, sender TEXT, recipient TEXT, task TEXT, label TEXT,
  ciphertext TEXT, created REAL, fetched INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS secrets(id INTEGER PRIMARY KEY, label TEXT, salt TEXT, hash TEXT, len INTEGER, username TEXT,
                                   tag TEXT);
-- the salted hash of each login that left secrets, which the trigger login_gone_kept writes (hub/scrub.py login_unseen)
CREATE TABLE IF NOT EXISTS logins_gone(salt TEXT, hash TEXT, PRIMARY KEY(salt, hash)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, agent TEXT, task INTEGER, kind TEXT, login TEXT, target TEXT,
  created REAL, ok INTEGER, result TEXT, finished REAL);
CREATE TABLE IF NOT EXISTS hits(id INTEGER PRIMARY KEY, path TEXT, ua TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY, ts REAL, agent TEXT, what TEXT);
CREATE TABLE IF NOT EXISTS agents(name TEXT PRIMARY KEY, last_seen REAL, alive TEXT, alive_ts REAL, pubkey TEXT,
  client TEXT, client_seen REAL);
CREATE TABLE IF NOT EXISTS agent_usage(name TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS attempts(task INTEGER, attempt INTEGER, created REAL, started REAL,
  ended REAL, reason TEXT, PRIMARY KEY(task,attempt));
CREATE TABLE IF NOT EXISTS calls(id INTEGER PRIMARY KEY, ts REAL, agent TEXT, task INTEGER, attempt INTEGER,
  name TEXT, args TEXT, ok INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS call_agent ON calls(agent, ts);
CREATE INDEX IF NOT EXISTS call_task_ok ON calls(task, ok);
CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, test INTEGER, created REAL, expected TEXT);
CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, case_id TEXT, kind TEXT, ts REAL, data TEXT);
CREATE TABLE IF NOT EXISTS ui_requests(request_id TEXT PRIMARY KEY, kind TEXT, need_id INTEGER,
  text TEXT, event_id INTEGER NOT NULL, created REAL NOT NULL, client TEXT NOT NULL,
  recipient TEXT NOT NULL DEFAULT 'manager', replaces_request_id TEXT, edits TEXT, connection INTEGER, hand TEXT,
  session TEXT, ask TEXT);
CREATE TABLE IF NOT EXISTS attachments(id INTEGER PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  mime TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, created REAL NOT NULL, client TEXT NOT NULL,
  message TEXT, kept REAL, knowledge TEXT);
CREATE TABLE IF NOT EXISTS owner_reports(id INTEGER PRIMARY KEY, text TEXT NOT NULL,
  about TEXT NOT NULL, created REAL NOT NULL, agent TEXT NOT NULL DEFAULT 'manager', in_reply_to TEXT);
CREATE TABLE IF NOT EXISTS thread_events(id INTEGER PRIMARY KEY, task INTEGER NOT NULL, attempt INTEGER NOT NULL,
  session TEXT NOT NULL, seq INTEGER NOT NULL, ts REAL, type TEXT NOT NULL, data TEXT NOT NULL, created REAL NOT NULL,
  UNIQUE(task, attempt, session, seq));
CREATE TABLE IF NOT EXISTS holds(id INTEGER PRIMARY KEY, task INTEGER NOT NULL, kind TEXT NOT NULL, by TEXT NOT NULL,
  note TEXT, state TEXT NOT NULL, created REAL NOT NULL, attempt INTEGER NOT NULL, confirmed REAL, detail TEXT,
  released REAL, released_by TEXT, resume_mode TEXT, hand TEXT);
CREATE TABLE IF NOT EXISTS outcomes(id INTEGER PRIMARY KEY, task INTEGER NOT NULL, attempt INTEGER NOT NULL,
  hold INTEGER NOT NULL, tool_call_id TEXT NOT NULL, title TEXT, kind TEXT, state TEXT NOT NULL, created REAL NOT NULL,
  resolved REAL, by TEXT, note TEXT, checker TEXT NOT NULL DEFAULT '', told INTEGER, asked INTEGER,
  UNIQUE(task, attempt, tool_call_id));
CREATE TABLE IF NOT EXISTS agent_limits(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, since REAL NOT NULL,
  until REAL NOT NULL, reset_known INTEGER NOT NULL, task INTEGER, ended REAL, resumed REAL);
CREATE TABLE IF NOT EXISTS ui_controls(request_id TEXT PRIMARY KEY, route TEXT NOT NULL, body TEXT NOT NULL,
  client TEXT NOT NULL, created REAL NOT NULL, result TEXT NOT NULL, hand TEXT, session TEXT);
CREATE TABLE IF NOT EXISTS machine_status(agent TEXT PRIMARY KEY, data TEXT NOT NULL, reported REAL NOT NULL);
-- C9 (package 6): a machine's first vault key, kept from its reports before the first session of any of its agents
-- (keep_first_store), and when that keep ended (closed), also with no key when no report came first. Only the
-- machine's removal deletes the row.
CREATE TABLE IF NOT EXISTS first_stores(machine TEXT PRIMARY KEY, key TEXT, at REAL, closed REAL);
CREATE TABLE IF NOT EXISTS machine_updates(agent TEXT PRIMARY KEY, state TEXT NOT NULL, requested REAL NOT NULL,
  desired TEXT, detail TEXT, started REAL, finished REAL);
CREATE TABLE IF NOT EXISTS goals(id INTEGER PRIMARY KEY, title TEXT NOT NULL, text TEXT NOT NULL, state TEXT NOT NULL,
  paused_by TEXT, revision INTEGER NOT NULL, limits TEXT NOT NULL, next_step TEXT, next_task INTEGER, next_set REAL,
  wake_at REAL, result TEXT, created REAL NOT NULL, updated REAL NOT NULL, reviewed_at REAL, review_asked REAL,
  event_id INTEGER, request_id TEXT NOT NULL, marker_kind TEXT, marker_since REAL, marker_detail TEXT, idle_since REAL,
  warned INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS goal_history(id INTEGER PRIMARY KEY, goal INTEGER NOT NULL, ts REAL NOT NULL, by TEXT NOT NULL,
  kind TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS goal_steps(id INTEGER PRIMARY KEY, goal INTEGER NOT NULL, n INTEGER NOT NULL,
  text TEXT NOT NULL, task INTEGER, state TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS spends(id INTEGER PRIMARY KEY, goal INTEGER NOT NULL, cents INTEGER NOT NULL,
  currency TEXT NOT NULL, what TEXT NOT NULL, task INTEGER, by TEXT NOT NULL, created REAL NOT NULL);
-- owner feature chat_stop: each press of Stop in the chat box (chat_stop_act). request is the stopped row of
-- ui_requests; line is the event of the hub's stop line, event the helper's event; hand is who pressed (request_hand).
-- state: requested, stopped or not_confirmed (CHAT_STOP_OVER). A press again after not_confirmed changes
-- the row, so a message has one row at most. cut is 1 once an answer of its helper cut a turn (helper_chat_stop),
-- and reads holds the ids that such answers named (a JSON list), which the end of the press makes unread again.
CREATE TABLE IF NOT EXISTS chat_stops(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, request TEXT NOT NULL,
  state TEXT NOT NULL, created REAL NOT NULL, settled REAL, detail TEXT, line INTEGER, event INTEGER, hand TEXT,
  cut INTEGER NOT NULL DEFAULT 0, reads TEXT, stop_uid TEXT);
CREATE TABLE IF NOT EXISTS goal_holds(hold INTEGER PRIMARY KEY, goal INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS parent_holds(hold INTEGER PRIMARY KEY, parent INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS restart_holds(hold INTEGER PRIMARY KEY, by TEXT NOT NULL, reason TEXT, created REAL NOT NULL,
  state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS machine_checks(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, requested REAL NOT NULL,
  state TEXT NOT NULL, completed REAL, detail TEXT);
CREATE TABLE IF NOT EXISTS session_tokens(agent TEXT NOT NULL, session_id TEXT NOT NULL, total INTEGER NOT NULL,
  last_activity REAL, reported REAL NOT NULL, PRIMARY KEY(agent, session_id));
-- The lane "Tokens by day and model" (owner API 1.260): what each session spent and when. Each usage report's increase
-- of a session's totals, for each model, in the slot of the session's newest call: the start of its 15 minutes, in
-- seconds since 1970 (SLOT_SECONDS), so that the slots of one day add up in every time zone. model '' is a model that
-- the report did not name; machine is the agent's machine at the report, NULL for an agent with no machine in
-- team.json and in what a start puts in (slot_fill).
CREATE TABLE IF NOT EXISTS token_slots(agent TEXT NOT NULL, session_id TEXT NOT NULL, slot INTEGER NOT NULL,
  model TEXT NOT NULL, input INTEGER NOT NULL, cache_read INTEGER NOT NULL, cache_write INTEGER NOT NULL,
  output INTEGER NOT NULL, calls INTEGER NOT NULL, machine TEXT, PRIMARY KEY(agent, session_id, slot, model));
CREATE INDEX IF NOT EXISTS token_slot_time ON token_slots(slot);
CREATE TABLE IF NOT EXISTS model_changes(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, by TEXT NOT NULL, "from" TEXT,
  "to" TEXT, why TEXT, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS steers(id INTEGER PRIMARY KEY, task INTEGER NOT NULL, attempt INTEGER NOT NULL,
  text TEXT NOT NULL, event_id INTEGER NOT NULL, request_id TEXT NOT NULL, client TEXT NOT NULL, created REAL NOT NULL,
  connection INTEGER, hand TEXT, session TEXT);
CREATE TABLE IF NOT EXISTS triggers(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, state TEXT NOT NULL, paused_by TEXT,
  paused_reason TEXT, revision INTEGER NOT NULL, schedule TEXT NOT NULL, check_spec TEXT, task TEXT NOT NULL,
  late_minutes INTEGER NOT NULL, max_tasks_per_day INTEGER NOT NULL, anchor REAL NOT NULL, next_due REAL,
  created REAL NOT NULL, updated REAL NOT NULL, request_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trigger_runs(id INTEGER PRIMARY KEY, trigger_id INTEGER NOT NULL, revision INTEGER NOT NULL,
  due REAL NOT NULL, manual INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL, reason TEXT, task INTEGER,
  created REAL NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS trigger_run_due ON trigger_runs(trigger_id, due) WHERE manual=0;
CREATE TABLE IF NOT EXISTS trigger_code(sha256 TEXT PRIMARY KEY, source TEXT NOT NULL, bytes INTEGER NOT NULL,
  created REAL NOT NULL, by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trigger_history(id INTEGER PRIMARY KEY, trigger_id INTEGER NOT NULL, revision INTEGER NOT NULL,
  ts REAL NOT NULL, by TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_keys(agent TEXT PRIMARY KEY, sha256 TEXT NOT NULL, created REAL NOT NULL,
  source TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS session_credentials(sha256 TEXT PRIMARY KEY, agent TEXT NOT NULL, kind TEXT NOT NULL,
  generation TEXT NOT NULL, task INTEGER, attempt INTEGER, created REAL NOT NULL, revoked REAL, ready REAL,
  listed REAL, stopped REAL);
CREATE TABLE IF NOT EXISTS responsibilities(id INTEGER PRIMARY KEY, agent TEXT NOT NULL,
  text TEXT NOT NULL,
  state TEXT NOT NULL, revision INTEGER NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
  created_by TEXT NOT NULL, request_id TEXT NOT NULL,
  marker_kind TEXT, marker_since REAL, marker_detail TEXT);
CREATE TABLE IF NOT EXISTS duty_cases(id INTEGER PRIMARY KEY, responsibility INTEGER NOT NULL, key TEXT NOT NULL,
  title TEXT NOT NULL, source TEXT NOT NULL, state TEXT NOT NULL, opened REAL NOT NULL, by TEXT NOT NULL,
  first_step REAL, closed REAL, closed_by TEXT, outcome TEXT, note TEXT, repeated INTEGER NOT NULL DEFAULT 0,
  opened_in INTEGER, holder TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS duty_case_open ON duty_cases(responsibility, key) WHERE state='open';
CREATE INDEX IF NOT EXISTS duty_case_key ON duty_cases(responsibility, key, state);
CREATE INDEX IF NOT EXISTS duty_case_next ON duty_cases(responsibility, key, id);
CREATE TABLE IF NOT EXISTS duty_joins(duty_case INTEGER NOT NULL, responsibility INTEGER NOT NULL, ts REAL NOT NULL,
  holder TEXT, PRIMARY KEY(duty_case, responsibility));
-- Each task that joined a case for another duty (open_case): the case does not close while one is open (close_case).
CREATE TABLE IF NOT EXISTS case_join_tasks(duty_case INTEGER NOT NULL, task INTEGER NOT NULL, ts REAL NOT NULL,
  PRIMARY KEY(duty_case, task));
CREATE TABLE IF NOT EXISTS duty_steps(id INTEGER PRIMARY KEY, duty_case INTEGER NOT NULL, key TEXT NOT NULL,
  text TEXT NOT NULL, task INTEGER, by TEXT NOT NULL, ts REAL NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS duty_step_key ON duty_steps(duty_case, key);
CREATE TABLE IF NOT EXISTS duty_reports(id INTEGER PRIMARY KEY, from_duty INTEGER NOT NULL, from_case INTEGER NOT NULL,
  from_task INTEGER NOT NULL, ticket TEXT NOT NULL, to_duty INTEGER NOT NULL, symptom TEXT NOT NULL,
  component TEXT NOT NULL, supplier TEXT, ids TEXT NOT NULL, task INTEGER, duty_case INTEGER, joined REAL,
  cause TEXT, next_step TEXT, covered REAL, told_task INTEGER, created REAL NOT NULL, summary TEXT, seen_at TEXT,
  email TEXT, for_customer TEXT);
CREATE INDEX IF NOT EXISTS duty_report_case ON duty_reports(duty_case);
CREATE INDEX IF NOT EXISTS duty_report_from ON duty_reports(from_case);
CREATE INDEX IF NOT EXISTS duty_report_task ON duty_reports(task);
CREATE INDEX IF NOT EXISTS duty_report_to ON duty_reports(to_duty);
CREATE INDEX IF NOT EXISTS duty_report_ticket ON duty_reports(from_duty, ticket, created);
CREATE INDEX IF NOT EXISTS duty_report_to_time ON duty_reports(to_duty, created);
CREATE INDEX IF NOT EXISTS duty_report_from_time ON duty_reports(from_duty, created);
-- Every case that a report was ever joined to (join_report), one row each and never changed or removed: a report whose
-- case closed without covering it may join another case, and duty_reports.duty_case then names only the newest one.
-- repeat_hand reads the earlier cases here (migrate fills it from duty_case for a report joined before this table).
CREATE TABLE IF NOT EXISTS report_joins(report INTEGER NOT NULL, duty_case INTEGER NOT NULL, ts REAL NOT NULL,
  PRIMARY KEY(report, duty_case));
CREATE INDEX IF NOT EXISTS report_join_case ON report_joins(duty_case);
-- A notice of an open case to the tickets of its joined reports (tell_tickets, lanes/tell-the-tickets-of-an-open-case.md):
-- one row for each ticket, and the session of the reporting duty that told it (`told_task`, 0 for a retired duty).
-- The reports stay open and joined, so the case's close still covers them.
CREATE TABLE IF NOT EXISTS case_notices(id INTEGER PRIMARY KEY, duty_case INTEGER NOT NULL, from_duty INTEGER NOT NULL,
  ticket TEXT NOT NULL, words TEXT NOT NULL, by TEXT NOT NULL, created REAL NOT NULL, told_task INTEGER);
CREATE INDEX IF NOT EXISTS case_notice_case ON case_notices(duty_case);
CREATE INDEX IF NOT EXISTS case_notice_told ON case_notices(told_task);
-- A question about a report (ask_reporter): its message is a waited agent message, and `task` is the session of the
-- reporting duty that answers it, once one has started. The answer (answer_report) is kept here, and its words
-- nowhere else: `answer` is the agent message that says an answer came, in the hub's words alone.
CREATE TABLE IF NOT EXISTS report_questions(message INTEGER PRIMARY KEY, report INTEGER NOT NULL, task INTEGER,
  created REAL NOT NULL, answer INTEGER, answered REAL, ids TEXT, seen_at TEXT, words TEXT, email TEXT);
CREATE INDEX IF NOT EXISTS report_question_report ON report_questions(report);
CREATE INDEX IF NOT EXISTS report_question_task ON report_questions(task);
-- A time that a session whose Shell box is off set for the case of its task (set_reminder, typed: case_reminder).
-- `task` is the session that set it and `duty_case` its case. At `due` the hub starts one new session for `key` in
-- the duty's line watch, unless a session that a new event of the key started did the work by then: `told_task` is
-- that new session, and `done` is when the time ended, with or without one (case_reminder_notices).
CREATE TABLE IF NOT EXISTS case_reminders(id INTEGER PRIMARY KEY, responsibility INTEGER NOT NULL, key TEXT NOT NULL,
  duty_case INTEGER NOT NULL, task INTEGER NOT NULL, due REAL NOT NULL, created REAL NOT NULL, done REAL,
  told_task INTEGER);
CREATE INDEX IF NOT EXISTS case_reminder_due ON case_reminders(due) WHERE done IS NULL;
CREATE INDEX IF NOT EXISTS case_reminder_key ON case_reminders(responsibility, key);
CREATE INDEX IF NOT EXISTS case_reminder_told ON case_reminders(told_task) WHERE told_task IS NOT NULL;
-- b5-privacy.md R4: `person` is the person whose own notes a version is (a person's session while people.apart is
-- on), which only that person's sessions read; NULL for the agent's notes, which the owner reads (notes_row).
CREATE TABLE IF NOT EXISTS agent_notes(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, text TEXT NOT NULL,
  revision INTEGER NOT NULL, created REAL NOT NULL, by TEXT NOT NULL, task INTEGER, duty_case INTEGER,
  why TEXT NOT NULL, person INTEGER);
CREATE INDEX IF NOT EXISTS agent_note_of ON agent_notes(agent, revision);
-- F15 piece 2: one row for each order of the manager's that put an agent's profile in order with no card
-- (profile_order_make): its commit before and after, the profile's size before and after, and `lines`, a JSON list of
-- each line that left a section or came back into it, with its section, the line before it (`after`) and, for a line
-- that left, its place. The owner reads it (GET /ui/profile-orders); `measured` is when the hub sent the manager the
-- agent's results before and after it (profile_orders_measure), or -1 when a later order of the same agent took its
-- place first; `owner_saved` is when the hub read that a write of the profile that is no order came since, a save or a
-- press of the owner's, which ends the way back of the order's lines (profile_orders_ended). `message`: the request id
-- of the owner's message at which an order of rule A changed the profile (profile_order_words), NULL for an order of
-- F15; such an order's lines have way `in` and `out`, and its `measured` is -1.
CREATE TABLE IF NOT EXISTS profile_orders(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, at REAL NOT NULL,
  commit_before TEXT NOT NULL, commit_after TEXT NOT NULL, size_before INTEGER NOT NULL, size_after INTEGER NOT NULL,
  lines TEXT NOT NULL, measured REAL, owner_saved REAL, message TEXT);
CREATE INDEX IF NOT EXISTS profile_order_of ON profile_orders(agent, id);
-- The summary of one line of each knowledge file (knowledge_index), and the git blob of the text it was written for:
-- a file whose blob is another one has changed since, and the manager is asked again (ask_for_summaries).
CREATE TABLE IF NOT EXISTS knowledge_summaries(path TEXT PRIMARY KEY, blob TEXT NOT NULL, summary TEXT NOT NULL,
  agent TEXT NOT NULL, at REAL NOT NULL);
-- R15: each of the owner's knowledge files (knowledge/owner/), off the configuration ref. Its bytes are a sealed blob of
-- the hub's store (blob_put), named by their SHA-256; `oid` is the git blob id of the same bytes, which the summaries
-- above and a session's seen mark compare as before; `title` and `source` are its heading (knowledge_heading), so a
-- list reads no blob. Who may read a file stays the Knowledge files section of each profile (knowledge_usable), and
-- `revision` counts its writes.
CREATE TABLE IF NOT EXISTS owner_knowledge(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
  oid TEXT NOT NULL, title TEXT, source TEXT, revision INTEGER NOT NULL DEFAULT 1, updated_at REAL NOT NULL,
  by TEXT NOT NULL DEFAULT 'owner', customer_visible INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS owner_knowledge_blob ON owner_knowledge(sha256);
-- Wave 2B: hierarchical owner knowledge sharing. Each row grants `path` to active manager/lead `anchor` and every
-- agent whose reporting line climbs through `anchor`. Customer-facing / closed sessions inherit a shared file only
-- when `owner_knowledge.customer_visible = 1` (V5-M1).
CREATE TABLE IF NOT EXISTS owner_knowledge_shares(path TEXT NOT NULL, anchor TEXT NOT NULL,
  PRIMARY KEY (path, anchor)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS owner_knowledge_shares_anchor ON owner_knowledge_shares(anchor);
-- R15: each text of an owner's knowledge file on the configuration ref (its git blob id) that the hub took in or took
-- off the ref (settle_owner_knowledge, commit_kit_file): such a text that comes back on the ref (the revert of an
-- undo, an older hub's restore) is only taken off again, never taken over the store's text or a file that the owner
-- deleted (the Door area's MUST M1 of the knowledge store's design).
CREATE TABLE IF NOT EXISTS owner_knowledge_ref(path TEXT NOT NULL, oid TEXT NOT NULL, PRIMARY KEY (path, oid));
-- R15: the files of a task's outputs/T-<id>/ as its last send left them (commit_outputs), each a sealed blob of the
-- store; `path` is the whole path, outputs/T-<id>/... A task of before R15 with no row keeps its files on the
-- configuration ref, which the readers read then (task_outputs). `lost`: when a start that took a restore found that
-- the copy did not hold the file's bytes (outputs_not_copied), else NULL.
CREATE TABLE IF NOT EXISTS task_output_files(task INTEGER NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
  size INTEGER NOT NULL, updated_at REAL NOT NULL, lost REAL, PRIMARY KEY (task, path));
CREATE INDEX IF NOT EXISTS task_output_blob ON task_output_files(sha256);
-- B-538: one row for each file that the manager removed from a finished task's folder (outputs_remove), kept for good:
-- what went (its SHA-256 and size), when, by whom and why. It holds no name of a file, because a name can hold a
-- customer's: read_output counts these rows, and commit_outputs takes no later send of a folder that has one.
CREATE TABLE IF NOT EXISTS task_output_removals(id INTEGER PRIMARY KEY, task INTEGER NOT NULL, sha256 TEXT NOT NULL,
  size INTEGER NOT NULL, at REAL NOT NULL, by TEXT NOT NULL, why TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS task_output_removed ON task_output_removals(task);
CREATE TABLE IF NOT EXISTS duty_history(id INTEGER PRIMARY KEY, responsibility INTEGER NOT NULL, ts REAL NOT NULL,
  by TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS memories(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, about TEXT NOT NULL,
  text TEXT NOT NULL, prevents TEXT NOT NULL, created REAL NOT NULL, by_task INTEGER, request_id TEXT NOT NULL,
  recalls INTEGER NOT NULL DEFAULT 0, recalled REAL,
  responsibility INTEGER, prevents_key TEXT, contradicted INTEGER NOT NULL DEFAULT 0, contradicted_at REAL,
  reinforced INTEGER NOT NULL DEFAULT 0, reinforced_at REAL, read_untrusted INTEGER NOT NULL DEFAULT 0,
  folded_into INTEGER, archived REAL,
  kind TEXT NOT NULL DEFAULT 'lesson', cost_minutes INTEGER, recheck TEXT,
  dropped REAL, dropped_by TEXT, drop_reason TEXT, label INTEGER);
CREATE INDEX IF NOT EXISTS memory_agent ON memories(agent, dropped, id);
CREATE TABLE IF NOT EXISTS memory_folds(summary INTEGER NOT NULL, member INTEGER NOT NULL, created REAL NOT NULL,
  by TEXT NOT NULL, PRIMARY KEY(summary, member));
CREATE INDEX IF NOT EXISTS memory_fold_member ON memory_folds(member);
-- The lessons that one start of a task showed whole (memory_shown_rows): what the start text is for, and the only way
-- the fleet can tell that a session had the chance to use a lesson. memory_contradicted counts a key that came back
-- against a lesson only once a start showed it.
CREATE TABLE IF NOT EXISTS memory_shown(memory INTEGER NOT NULL, task INTEGER NOT NULL, attempt INTEGER NOT NULL,
  at REAL NOT NULL, PRIMARY KEY(memory, task, attempt));
CREATE INDEX IF NOT EXISTS memory_shown_task ON memory_shown(task);
-- History search (AUTONOMY.md P6): one row for each record and each agent that took part in it, made by the streams
-- of HISTORY_STREAMS from the rows above. Its words are indexed in history_fts, which migrate makes where sqlite3 has
-- FTS5 (history_search_probe). `src` and `src_id` name the row it came from; `text` keeps its words, except a tool
-- record's where the index holds them, which are read back from that row. `person` is P-<id>, an agent, or owner.
-- `label` and `closed` are who may read the row (b5-privacy.md R1, history_label), as task_labels has them, written
-- when the row is made; NULL for a row from before them, which is no person's until history_heal makes it again from
-- its record (index history_of_label: migrate).
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, kind TEXT NOT NULL, ref TEXT NOT NULL,
  person TEXT, task INTEGER, at REAL NOT NULL, owner_chat INTEGER NOT NULL DEFAULT 0, src TEXT NOT NULL,
  src_id INTEGER, text TEXT, label INTEGER, closed INTEGER);
CREATE INDEX IF NOT EXISTS history_agent_at ON history(agent, at);
CREATE INDEX IF NOT EXISTS history_of_task ON history(task, at) WHERE task IS NOT NULL;
CREATE INDEX IF NOT EXISTS history_of_person ON history(person, at) WHERE person IS NOT NULL;
CREATE INDEX IF NOT EXISTS history_of_ref ON history(ref, agent) WHERE kind<>'tool';
-- the newest rows of every agent (the owner's search with no words), with none of the filters above
CREATE INDEX IF NOT EXISTS history_at ON history(at);
-- the ids of the history's rows that the raw sweep took, whose words the index still holds (history_unindex)
CREATE TABLE IF NOT EXISTS history_unindexed(id INTEGER PRIMARY KEY);
-- b5-privacy.md, R1: the label of a task's rows for the rules of who reads them, written when the task is born
-- (task_birth_label) and never changed: a person's id, NO_PERSON, LABEL_OWNER or LABEL_OWN, and closed, the mark of
-- that person's role then (1: its tools off, 0: on, NULL: not known). A task with no row was born before this table,
-- or in a release before it: task_person walks its links, and task_labels_rows writes its row at the start. A table
-- of its own and not columns of tasks, so that GET /ui/state, which gives each column of a task, stays as it was.
CREATE TABLE IF NOT EXISTS task_labels(task INTEGER PRIMARY KEY, label INTEGER NOT NULL, closed INTEGER);
-- Local Work Bridge (DESIGN.md v3.1, section 2.1): the branch of a repository that a task works on ('in', a handoff,
-- written only by admit_task) or that it delivered ('out'). repo is lowercase owner/name, branch a checked branch name
-- (repo_ref_validate), sha 40 lowercase hex or NULL, pushed 1 only for an 'out' row whose origin branch held HEAD. No
-- agent column, so a rename or a removal of an agent has nothing here to move. A table of its own, so that GET
-- /ui/state, which gives each column of a task, stays as it was.
CREATE TABLE IF NOT EXISTS task_repo_refs(task INTEGER NOT NULL, repo TEXT NOT NULL, direction TEXT NOT NULL,
  branch TEXT NOT NULL, sha TEXT, pushed INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL,
  PRIMARY KEY(task, repo, direction));
CREATE INDEX IF NOT EXISTS idx_task_repo_refs_repo ON task_repo_refs(repo, direction);
-- b5-privacy.md, R1: the same for each row of a conversation (CM-<cm>), which no task holds when the conversation is
-- closed (a customer's): the conversation's person, and closed, the mark of that person's role when the row was
-- written. The row's agent is its conversation's, which an agent's rename moves and its removal decides. The trigger
-- message_label_birth (MESSAGE_LABEL_TRIGGER) writes it with each row; message_labels_rows the older rows'.
CREATE TABLE IF NOT EXISTS message_labels(cm INTEGER PRIMARY KEY, person INTEGER NOT NULL, closed INTEGER);
CREATE TABLE IF NOT EXISTS tool_commands(agent TEXT NOT NULL, request_id TEXT NOT NULL, tool TEXT NOT NULL,
  digest TEXT NOT NULL, receipt TEXT NOT NULL, created REAL NOT NULL, PRIMARY KEY(agent, request_id));
CREATE TABLE IF NOT EXISTS chat_in(id INTEGER PRIMARY KEY, account TEXT NOT NULL, msg_id TEXT NOT NULL, chat TEXT NOT NULL,
  sender TEXT, result TEXT NOT NULL, request_id TEXT, created REAL NOT NULL, UNIQUE(account, msg_id));
CREATE TABLE IF NOT EXISTS chat_out(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, app TEXT, account TEXT NOT NULL,
  chat TEXT, sender TEXT, text TEXT, reply_to TEXT, prefix TEXT, ids TEXT, seconds INTEGER, state TEXT NOT NULL,
  created REAL NOT NULL, updated REAL NOT NULL, given REAL, parts INTEGER, platform_ids TEXT, error TEXT,
  report INTEGER, request_id TEXT, again_of INTEGER);
CREATE TABLE IF NOT EXISTS owner_handles(app TEXT NOT NULL, id TEXT NOT NULL, alias TEXT, name TEXT, linked REAL NOT NULL,
  PRIMARY KEY(app, id));
CREATE TABLE IF NOT EXISTS link_codes(id INTEGER PRIMARY KEY, purpose TEXT NOT NULL, app TEXT NOT NULL,
  sha256 TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL, used REAL);
CREATE TABLE IF NOT EXISTS link_failures(id INTEGER PRIMARY KEY, app TEXT NOT NULL, sender TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS chat_ignored(id INTEGER PRIMARY KEY, account TEXT NOT NULL, sender TEXT, name TEXT,
  preview TEXT, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS chat_status(account TEXT PRIMARY KEY, state TEXT NOT NULL, user TEXT, name TEXT,
  application_id TEXT, error TEXT, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS chat_link(account TEXT PRIMARY KEY, state TEXT NOT NULL, qr TEXT, expires REAL, error TEXT,
  at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS chat_counts(day TEXT NOT NULL, account TEXT NOT NULL, what TEXT NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY(day, account, what));
-- Telegram (CHAT-APPS.md section 19): a group or a channel that a Telegram bot of the fleet is in, as the bridge last
-- reported it. added_by is the user who put the bot there: its agent posts only where that user is the owner.
CREATE TABLE IF NOT EXISTS chat_places(account TEXT NOT NULL, chat TEXT NOT NULL, kind TEXT NOT NULL, title TEXT,
  username TEXT, status TEXT NOT NULL, can_post INTEGER NOT NULL, added_by TEXT, moved_to TEXT, updated REAL NOT NULL,
  PRIMARY KEY(account, chat));
-- The two IDs of a WhatsApp account, its number and its hidden one, as the newest message that named one of them with
-- another one said it (chat_pair_rows): whose a chat under either ID is (person_chat). person: whose that message was,
-- at: when it came (handle_at). person is 0 once the owner removed them whole, so that a number that they wrote from
-- is not taken for somebody else's again; then the row stays while a handle there is one of the two
-- (chat_pair_gone_rows).
-- number_gone 1: the owner removed the number from somebody since (handle_moved_rows, or settle_handles_gone for an
-- older hub), so this pair says whose the chat under the hidden ID is, and no more whose the one under the number is,
-- until a message names both again.
CREATE TABLE IF NOT EXISTS chat_pairs(number TEXT PRIMARY KEY, hidden TEXT NOT NULL UNIQUE, person INTEGER NOT NULL,
  at REAL NOT NULL, number_gone INTEGER);
CREATE TABLE IF NOT EXISTS agent_messages(id INTEGER PRIMARY KEY, sender TEXT NOT NULL, sender_task INTEGER,
  recipient TEXT NOT NULL, text TEXT NOT NULL, in_reply_to INTEGER, created REAL NOT NULL, read_at REAL,
  request_id TEXT NOT NULL, depth INTEGER NOT NULL DEFAULT 0, event_id INTEGER, UNIQUE(sender, request_id));
-- Other people who may message an agent (CHAT-APPS.md section 7). The owner's routes write these tables (POST
-- /ui/people, /ui/people/<id>/handles, /ui/roles), and the owner tools reach them too, so a bind of an outside identity
-- there takes the owner's own hand (outside_bind_allowed, UI-API.md 1.395). Two more writers, each the identity's own
-- proof: a Telegram invite's Start (telegram_start) adds its sender's handle, and a member device's own Leave
-- (teams_person_links) takes its Founderizer row away. No agent reaches them. They are in the database and never in
-- git, because they hold other people's names, handles and words, and every agent reads the checkout.
-- bound: since when an outside identity was bound to the person, kept when that handle goes (the trigger
-- person_bound_kept, person_bound): a removal never makes a later bind of theirs a first one (UI-API.md 1.395).
-- handle_gone: when the owner last removed a WhatsApp account from the person, or something that the hub knew of one
-- ended (ids_end_rows, person_chat).
CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, note TEXT,
  daily INTEGER, blocked REAL, added REAL NOT NULL, bound REAL, handle_gone REAL);
CREATE TABLE IF NOT EXISTS person_handles(app TEXT NOT NULL, handle TEXT NOT NULL, person INTEGER NOT NULL,
  alias TEXT, name TEXT, added REAL NOT NULL, PRIMARY KEY(app, handle));
CREATE TABLE IF NOT EXISTS person_agents(person INTEGER NOT NULL, agent TEXT NOT NULL, added REAL NOT NULL,
  PRIMARY KEY(person, agent));
-- What one person's conversations with one agent may use (person access plan, section 2). No row is All: whatever the
-- agent holds, now and later. A row is a list, {"repo:<owner/name>": level, "secret:bws://<uuid>": level} as JSON,
-- each used at the lower of its level and the agent's own. Only the owner writes it. It is a table of its own, because
-- ui_person writes person_agents again at each save of a person's agents, and a list outlives an untick.
CREATE TABLE IF NOT EXISTS person_scopes(person INTEGER NOT NULL, agent TEXT NOT NULL, grants TEXT NOT NULL,
  updated REAL NOT NULL, PRIMARY KEY(person, agent));
-- The roles a person can hold (AUTONOMY.md P1): a name, what the agent is told about such a person in the owner's
-- words, one switch (tools: 1 runs their conversations with the agent's own tools, 0 keeps them closed) and the
-- messages a day of a closed role (NULL: no limit). Only the owner writes it.
CREATE TABLE IF NOT EXISTS roles(name TEXT PRIMARY KEY, prompt TEXT NOT NULL, tools INTEGER NOT NULL, daily INTEGER,
  created REAL NOT NULL, updated REAL NOT NULL);
-- The set of access of a role (Founderizer for Teams, design 3). No row: the role has no set. grants NULL is All.
-- Teams data, dormant in Core (TEAMS_TABLES): Core only moves a role's or an agent's name in it and deletes by a
-- name, and only the Teams part reads its rows and applies them into the people tables.
CREATE TABLE IF NOT EXISTS role_sets(role TEXT NOT NULL, agent TEXT NOT NULL, grants TEXT, updated REAL NOT NULL,
  PRIMARY KEY(role, agent));
-- A person's links to the Founderizer app (Founderizer for Teams, design 4; agent-sharing-spec.md 5.3): one for each
-- Founderizer row of person_handles, whose handle is the link's id, and the asks of the devices that want to join it.
-- Teams data, dormant in Core (TEAMS_TABLES): only the Teams part person_links writes them and reads them. Core only
-- deletes the rows of a person whom the owner removes and of a Founderizer row that the owner removes, also when no
-- Teams file is there (links_gone_rows, decision D24). No key and no invite is in them: the part's key file has those.
-- The join wire (build design (a), section 8) adds kind, the kind of the device, and ref, 16 random hex characters
-- that are the device's name in the person's own list of devices (migrate adds both to a database of before).
CREATE TABLE IF NOT EXISTS person_links(link TEXT PRIMARY KEY, person INTEGER NOT NULL, state TEXT NOT NULL,
  from_name TEXT, created REAL NOT NULL, invited REAL, expires REAL, device_key TEXT, device TEXT, joined REAL,
  count INTEGER NOT NULL DEFAULT 0, held REAL, need INTEGER, ended REAL, kind TEXT, ref TEXT);
CREATE TABLE IF NOT EXISTS person_link_asks(link TEXT NOT NULL, device_key TEXT NOT NULL, device TEXT,
  code TEXT NOT NULL, state TEXT NOT NULL, asked REAL NOT NULL, PRIMARY KEY(link, device_key));
-- The join wire's codes and asks (build design (a), section 8): a code of a role, of a person or of a person's new
-- device (kind role, person or device), and one ask for each device that typed a code. invite_codes.state is open,
-- spent or ended, and invite_asks.state is offered, asks, joined, refused, again or ended. invite_asks.person is NULL
-- for a role's code until its let-in. invite_asks.made_mark is the mark of the person's row as a role's let-in made it,
-- and failed_need the id of the request of a check that failed (section 9b; invite_codes.made and told are other
-- things). Teams data, dormant in Core (TEAMS_TABLES): only the Teams part person_links writes them and reads them.
-- Core only deletes the rows of a person whom the owner removes (links_gone_rows), gives a renamed role's codes the new
-- name, and ends each code of a deleted role, which then keeps role NULL (ui_role). No column holds a code, its lookup,
-- its box, the invited address or a proof: the part's key file has those. These tables are not join_codes, which holds
-- the codes of the servers that join the fleet.
CREATE TABLE IF NOT EXISTS invite_codes(id TEXT PRIMARY KEY, kind TEXT NOT NULL, role TEXT, person INTEGER,
  link TEXT, made REAL NOT NULL, expires REAL NOT NULL, grants INTEGER NOT NULL, joined INTEGER NOT NULL DEFAULT 0,
  rang REAL, told INTEGER NOT NULL DEFAULT 0, need INTEGER, alone INTEGER NOT NULL DEFAULT 1,
  hand TEXT, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS invite_asks(id TEXT PRIMARY KEY, code TEXT NOT NULL, person INTEGER,
  device_key TEXT NOT NULL, kind TEXT NOT NULL, name TEXT, state TEXT NOT NULL, asked REAL NOT NULL,
  wrong INTEGER NOT NULL DEFAULT 0, wrong_id TEXT, need INTEGER, offer BLOB, confirm TEXT, joined_id TEXT,
  made_mark TEXT, failed_need INTEGER,
  UNIQUE(code, device_key));
-- One conversation for each (person, agent) pair, and its whole record: the person's messages, the agent's replies,
-- the questions and work requests it raised, and the owner's answers. `who` is person, agent, owner or action.
CREATE TABLE IF NOT EXISTS conversations(id INTEGER PRIMARY KEY, person INTEGER NOT NULL, agent TEXT NOT NULL,
  account TEXT NOT NULL, chat TEXT NOT NULL, sender TEXT, state TEXT NOT NULL, created REAL NOT NULL,
  last REAL NOT NULL, UNIQUE(person, agent));
-- B5 piece 0w: each first line of a chat of a conversation (conversation_line): the chat's account, the account's own
-- user then (its number or its bot) and the key of the person's handle (notice_place), the line's outbound item (0: a
-- line of before this table; NULL: a line owed, which fell due while the owner paused the conversation), and when
-- the chat started over since (reset)
CREATE TABLE IF NOT EXISTS conversation_notices(id INTEGER PRIMARY KEY, conversation INTEGER NOT NULL,
  account TEXT NOT NULL, identity TEXT, handle TEXT NOT NULL, item INTEGER, created REAL NOT NULL, reset REAL);
CREATE INDEX IF NOT EXISTS conversation_notices_chat ON conversation_notices(conversation, account, handle);
CREATE TABLE IF NOT EXISTS conversation_messages(id INTEGER PRIMARY KEY, conversation INTEGER NOT NULL, who TEXT NOT NULL,
  text TEXT NOT NULL, created REAL NOT NULL, read_at REAL, msg_id TEXT, reply_to INTEGER, need INTEGER,
  outbound INTEGER, event INTEGER);
-- The tasks of a removed person's conversations, and their parts (person_remove). Their link to the conversation is
-- gone with it, so this row is what says, at each later write of one of their sessions, that its words are not kept.
CREATE TABLE IF NOT EXISTS removed_tasks(task INTEGER PRIMARY KEY, at REAL NOT NULL);
-- P1's acts (p1-today.md section 4, piece T1): one thing that waits for one person, the record of P1, P2 and P7. A
-- Core table, as a chat app's buttons work with no Teams. Its key `id` is 16 random hex characters, made and kept at
-- the offer (act_offer_rows), never the number of a task, a message or a card, so a restore cannot make a key name
-- another act. kind: question (a message_contact with waits; T1), draft, undo or decision (T2, T3, T6, P7). person:
-- who may answer, and NULL for an act of the owner's chat (P5 A0); agent: whose act, and NULL for an act of a card
-- with more than one asker (P7 2.1); conversation and cm: where, and the agent's message that carries it, a
-- conversation_messages id only; task: the task that waits (for undo: the finished task); need: P7's card. options
-- (JSON), recommended, undo_words, mail and hash: none for T1's question. state: open, answered (a press or typed
-- words), ended (its task ended, its wait ended, a newer draft) or moved (P7). chosen, by, via, at: the option's
-- number (none for typed words), 'P-<id>' or 'owner', app:<link>, chat:<account> or owner:<device>, and the time.
-- started: the one task, duty or send of a press (act_started). An existing database gets both tables from these
-- lines at its next start: no column of an older table is named.
CREATE TABLE IF NOT EXISTS acts(id TEXT PRIMARY KEY, kind TEXT NOT NULL, person INTEGER, agent TEXT,
  conversation INTEGER, cm INTEGER, task INTEGER, need INTEGER, options TEXT, recommended INTEGER, undo_words TEXT,
  mail TEXT, hash TEXT, state TEXT NOT NULL, chosen INTEGER, by TEXT, via TEXT, at REAL, started INTEGER,
  created REAL NOT NULL);
-- one act for each thing that a press started, in each kind: an Undo task's id (T3), a duty's (W1) and a draft's own
-- message (T6: the one send of its Send, whose record is tool_commands' row of the agent and the act's id) are three
-- series, so one number can stand in two kinds, and a press of one never fails for the other
CREATE UNIQUE INDEX IF NOT EXISTS act_started ON acts(kind, started) WHERE started IS NOT NULL;
-- the act of an agent's message: `read` for each message of a page, and the end or the answer of a wait
-- (acts_close_rows: cm IN (...) AND conversation=?)
CREATE INDEX IF NOT EXISTS act_of_message ON acts(cm);
-- the open acts of a task, which each end of a task asks for (end_waits: task=? AND state='open')
CREATE INDEX IF NOT EXISTS act_open_task ON acts(task) WHERE state='open';
-- a person's acts, which their removal deletes by the key written at the source (person_remove: person=?)
CREATE INDEX IF NOT EXISTS act_of_person ON acts(person);
-- an agent's acts, which its delete takes with their presses and its rename moves (remove_rows: agent=?, and the
-- loops of REMOVED_OWN and AGENT_COLUMNS)
CREATE INDEX IF NOT EXISTS act_of_agent ON acts(agent);
-- W1 piece 2: the open acts of one kind of a conversation, which a newer own_work offer ends and whose drafts the
-- chat app's line counts (OWN_WORK_OFFERS_END, OWN_WORK_DRAFTS: conversation=? AND kind=... AND state='open')
CREATE INDEX IF NOT EXISTS act_open_of_conversation ON acts(conversation, kind) WHERE state='open';
-- One press of an act (T2 writes them): the key is (via, request), as chat_in keys by (account, msg_id), because an
-- app's request UUID, a Telegram callback id and a WhatsApp message id are different name spaces. code: the kept
-- answer, which the same (via, request) gets again, also after a restart.
CREATE TABLE IF NOT EXISTS act_presses(via TEXT NOT NULL, request TEXT NOT NULL, act TEXT NOT NULL, code TEXT NOT NULL,
  at REAL NOT NULL, PRIMARY KEY(via, request));
-- the presses of an act, which a removal deletes with the person's acts (person_remove: act IN (...))
CREATE INDEX IF NOT EXISTS act_press_of_act ON act_presses(act);
-- P2 piece 2 (p2-front-door.md section 6 (b)): each person's choice of how an agent sends their emails, where the
-- owner's grant of its mailbox is send, which the hub keeps from the person's press of the mail question
-- (mail_choice_rows). A setting of the person's, never a standing item. person: people.id, or MAIL_OWNER for the owner,
-- whose answer holds for the owner's own chat and requests only. choice: 'first' (show me first: no session that
-- works for them has gmail_send) or 'self' (send them yourself); NULL until their first press. act: the newest mail
-- question of the pair (mail_ask_rows), whose press alone sets the choice. at: the time of the last write. Core, as
-- acts: a chat app's press works with no Teams.
CREATE TABLE IF NOT EXISTS mail_choices(person INTEGER NOT NULL, agent TEXT NOT NULL, choice TEXT, act TEXT,
  at REAL NOT NULL, PRIMARY KEY(person, agent));
CREATE TABLE IF NOT EXISTS join_codes(id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, name TEXT NOT NULL,
  kind TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL, used REAL, canceled REAL, address TEXT,
  key_sha256 TEXT);
CREATE TABLE IF NOT EXISTS join_failures(id INTEGER PRIMARY KEY, address TEXT NOT NULL, ts REAL NOT NULL);
CREATE INDEX IF NOT EXISTS join_failure_of_address ON join_failures(address);
-- The keyed reads of the configuration ref over /code/ (config_read_kept): one row for each reader, by its kind
-- (agent, server, vault or owner) and its name, with the time that its key was registered (key_made), the count of
-- its fetches with that key and the times of its first and last one. Step (c) reads it (config_keyed_waits). Never a
-- key and never a key's hash.
CREATE TABLE IF NOT EXISTS config_reads(kind TEXT NOT NULL, name TEXT NOT NULL, key_made REAL,
  reads INTEGER NOT NULL, first REAL NOT NULL, last REAL NOT NULL, PRIMARY KEY(kind, name));
CREATE TABLE IF NOT EXISTS mac_setups(server TEXT PRIMARY KEY, agent TEXT NOT NULL, runtime TEXT NOT NULL,
  state TEXT NOT NULL, boot TEXT, restarts INTEGER NOT NULL DEFAULT 1, reported REAL, tries INTEGER NOT NULL DEFAULT 0,
  checks INTEGER NOT NULL DEFAULT 0, token TEXT, task INTEGER, seen REAL, created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS server_keys(server TEXT PRIMARY KEY, sha256 TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS server_status(server TEXT PRIMARY KEY, data TEXT NOT NULL, reported REAL NOT NULL);
-- The outgoing gate's records (agent-outgoing-connections-proposal.md, step 1): one row for each agent, registrable
-- domain, port, verdict and kind of address, never one for each connection (port 0 of the kind `local` is every port
-- of the agent's own machine from EGRESS_LOCAL_PORTS on); the full names under each, up to EGRESS_NAMES_MOST; and each
-- server's gate as its service last read it.
CREATE TABLE IF NOT EXISTS egress_hosts(agent TEXT NOT NULL, domain TEXT NOT NULL, port INTEGER NOT NULL,
  verdict TEXT NOT NULL, cls TEXT NOT NULL, dns INTEGER NOT NULL DEFAULT 0, conns INTEGER NOT NULL DEFAULT 0,
  up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0, first REAL NOT NULL, last REAL NOT NULL,
  over INTEGER NOT NULL DEFAULT 0, longest INTEGER NOT NULL DEFAULT 0, server TEXT,
  PRIMARY KEY(agent, domain, port, verdict, cls));
CREATE TABLE IF NOT EXISTS egress_names(agent TEXT NOT NULL, domain TEXT NOT NULL, name TEXT NOT NULL,
  PRIMARY KEY(agent, domain, name));
-- The address that connected, where the gate's dial took another address of the agent's own answer than the agent's
-- destination (vault.py Egress.fallback, `via`): one row for each row of egress_hosts and each such address, so that
-- two connections of one name to two addresses stay two rows, beside egress_hosts, which counts each connection too.
-- A table of its own and no column of egress_hosts: its key cannot take a new column with no copy of the table, and
-- an older hub after a rollback writes egress_hosts by that key. A row of before it has none. No age prunes it, as
-- none prunes egress_hosts: EGRESS_AGENT_VIAS bounds it.
CREATE TABLE IF NOT EXISTS egress_vias(agent TEXT NOT NULL, domain TEXT NOT NULL, port INTEGER NOT NULL,
  verdict TEXT NOT NULL, cls TEXT NOT NULL, via TEXT NOT NULL, conns INTEGER NOT NULL DEFAULT 0, first REAL NOT NULL,
  last REAL NOT NULL, server TEXT, PRIMARY KEY(agent, domain, port, verdict, cls, via));
CREATE INDEX IF NOT EXISTS egress_hosts_last ON egress_hosts(agent, last);
-- The home reading (the session wall, version 2, slice 0): one row for each agent and item of what stays in its home,
-- as its server's service read it (home_reading.py), and each agent's last reading.
CREATE TABLE IF NOT EXISTS home_items(agent TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, size INTEGER,
  sha256 TEXT, task TEXT, first REAL NOT NULL, changed REAL NOT NULL, gone REAL, server TEXT,
  PRIMARY KEY(agent, kind, name));
CREATE TABLE IF NOT EXISTS home_readings(agent TEXT PRIMARY KEY, server TEXT, read REAL, reported REAL NOT NULL,
  error TEXT, more INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS egress_servers(server TEXT PRIMARY KEY, gate TEXT, other_users INTEGER NOT NULL DEFAULT 0,
  reported REAL NOT NULL, down INTEGER NOT NULL DEFAULT 0, unloaded INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS server_jobs(id INTEGER PRIMARY KEY, server TEXT NOT NULL, kind TEXT NOT NULL, agent TEXT,
  runtime TEXT, state TEXT NOT NULL, step TEXT, detail TEXT, prompt TEXT, created REAL NOT NULL, updated REAL NOT NULL,
  was TEXT, timed_out INTEGER, user TEXT);
-- DevOps plan C4: the door's record as the hub read it (no content, no value), and the sealed copies that wait for the
-- door to fetch them from its own address
CREATE TABLE IF NOT EXISTS door_record(n INTEGER PRIMARY KEY, ts REAL NOT NULL, caller TEXT NOT NULL, target TEXT,
  action TEXT, kind TEXT NOT NULL, outcome TEXT NOT NULL, why TEXT);
CREATE TABLE IF NOT EXISTS door_copies(id INTEGER PRIMARY KEY, login TEXT NOT NULL, sealed TEXT NOT NULL,
  created REAL NOT NULL, fetched REAL, sha256 TEXT);
-- A sign-in that the owner drives (machine_signin; PRODUCT.md 4.5 names this table). The row carries its state and
-- nothing of the sign-in itself:
-- the provider's link, the code it shows and the code the owner pastes live in memory only (LIVE_LOGINS) and are
-- forgotten when they are used, when the sign-in ends and when the hub restarts. `timed_out` (1 or NULL): it failed
-- only because the owner's own step did not come in time, which the app does not show as a failure.
-- One row is the sign-in of one server account (T-13014): `unit` is "<server>|<runtime>|<uid or agent:<name>>"
-- (sign_in_unit), with its `server` and `uid`; `agent` is the agent whose helper runs it. `expected`: the email of the
-- account that the unit last named when it started; `account_email` and `account_verified` (1 or 0): what the
-- runtime itself named at its end, NULL for "account unknown". Never a token.
-- `renew` is 1 on a renewal (start_renewal), the same account signed in again while its agents work, and NULL on each
-- other sign-in, which has none of the rest. `phase`: how far it is once the owner's step is over (RENEW_PHASES), NULL
-- before and after. `check_at`: when the hub asks for the check of one at a usage limit. `expected_org` and
-- `account_org`: the organizations beside the two emails. `ends_before` and `ends_after`: the sign-in's end, in
-- seconds, before it and as its helper read it after. `reason` (RENEW_REASONS), `signed_in` and `held` (1, 0 or NULL
-- for "not said"): what its helper said at a failure; `held` also while it still reads the account, and later from its
-- machine's reading (held_said). `checked`: when the hub last asked for a check. `check_only`: 1 when the hub itself
-- began it, to check a later end that a failed one left (renewal_checks).
-- `keeps` is 1 on a switch to another account that keeps the old one until the new one is in (SWITCH_FEATURE), and NULL
-- on each other sign-in. Of a renewal's fields it has only `phase`, and of the phases only `saving`.
CREATE TABLE IF NOT EXISTS signin_jobs(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, runtime TEXT NOT NULL,
  state TEXT NOT NULL, detail TEXT, created REAL NOT NULL, updated REAL NOT NULL, timed_out INTEGER, server TEXT,
  uid INTEGER, unit TEXT, expected TEXT, account_email TEXT, account_verified INTEGER, renew INTEGER, phase TEXT,
  check_at INTEGER, expected_org TEXT, account_org TEXT, ends_before INTEGER, ends_after INTEGER, reason TEXT,
  signed_in INTEGER, held INTEGER, checked REAL, check_only INTEGER, keeps INTEGER);
-- kind: the kind of app that took the device's key (OWNER_DEVICE_KINDS), NULL for an iPhone from before the kind.
CREATE TABLE IF NOT EXISTS owner_devices(device TEXT PRIMARY KEY, sha256 TEXT NOT NULL, created REAL NOT NULL,
  last_seen REAL, kind TEXT);
CREATE TABLE IF NOT EXISTS owner_device_codes(id INTEGER PRIMARY KEY, device TEXT NOT NULL, sha256 TEXT NOT NULL,
  created REAL NOT NULL, expires REAL NOT NULL, used REAL);
CREATE TABLE IF NOT EXISTS owner_device_tries(id INTEGER PRIMARY KEY, device TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS owner_device_contacts(device TEXT PRIMARY KEY, ts REAL NOT NULL, auth TEXT);
-- Track B · B1: per-device P-256 certificates issued by the fleet Hub CA for the Founderizer Cloud mTLS door.
-- Rows are never deleted on device removal: revoked_at is stamped so every unexpired revoked cert stays in revoked.txt.
CREATE TABLE IF NOT EXISTS cloud_device_certs(tbs_sha256 TEXT PRIMARY KEY, device TEXT NOT NULL, role TEXT NOT NULL,
  cn TEXT NOT NULL, not_after REAL NOT NULL, created REAL NOT NULL, revoked_at REAL);
-- The certificates of the fleet's Cloud servers (T-18135), which the servers' own gate sends in place of an address.
-- cn: the name in the certificate, which never changes; server: its server's name now, which follows a rename
-- (MACHINE_COLUMNS). renewed_from: the digest of the certificate that it renews. No row is ever deleted: a server
-- that leaves the fleet has its rows revoked, and each revoked one stays in revoked.txt up to its end.
CREATE TABLE IF NOT EXISTS cloud_server_certs(tbs_sha256 TEXT PRIMARY KEY, server TEXT NOT NULL, cn TEXT NOT NULL,
  not_before REAL NOT NULL, not_after REAL NOT NULL, created REAL NOT NULL, revoked_at REAL, renewed_from TEXT);
-- Wave C2b (C2b-S5): a pairing's request_id (POST /ui/cloud/devices/pair), so its retry gives the same device and
-- certificate again with a new device key, and a lost answer takes none of the owner's four places. sha256: of the
-- request's fields; answer: the answer as JSON with no device key, which the hub never keeps.
CREATE TABLE IF NOT EXISTS cloud_pairs(request_id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, device TEXT NOT NULL,
  tbs_sha256 TEXT NOT NULL, answer TEXT NOT NULL, created REAL NOT NULL);
-- What each of the owner's apps said that it draws (APP_DRAWS, owner API 1.285). app: `computer`, or `device/<name>`.
-- key: the SHA-256 of the key that the read came with ('' for a computer on a hub with no key file), and db: the hub's
-- generation then, so a new key, a new enrollment and a restore each end the word. names: a JSON list.
CREATE TABLE IF NOT EXISTS app_draws(app TEXT PRIMARY KEY, key TEXT NOT NULL, db TEXT NOT NULL,
  names TEXT NOT NULL, said REAL NOT NULL);
-- The connected apps (the build specification of the MCP address, section 2): the owner's one-time code, the apps'
-- clients, the authorization codes, the connections, their tokens and the receipts of their commands. Each sha256 is
-- of the raw value: no raw code or token is kept. An open sign-in page has no row: its handle carries its fields with
-- the hub's HMAC (oauth_server.make_handle). An authorization code carries what its connection needs, and the
-- connection is made at its exchange (connection: then its id), so no connection is there without a token.
-- redirect_uris of a grant: a metadata document's redirects, for its client row. dropped of a token: its pair gave
-- way to another in a race of two refreshes (capp_token), and any later use of it is a reuse.
CREATE TABLE IF NOT EXISTS capp_codes(id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, level TEXT NOT NULL,
  created REAL NOT NULL, expires REAL NOT NULL, used REAL);
CREATE TABLE IF NOT EXISTS capp_clients(id INTEGER PRIMARY KEY, client_id TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
  name TEXT, redirect_uris TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS capp_grants(sha256 TEXT PRIMARY KEY, client TEXT NOT NULL, name TEXT NOT NULL,
  redirect_host TEXT NOT NULL, level TEXT NOT NULL, redirect_uri TEXT NOT NULL, redirect_uris TEXT,
  code_challenge TEXT NOT NULL, resource TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL, used REAL,
  connection INTEGER);
CREATE TABLE IF NOT EXISTS capp_connections(id INTEGER PRIMARY KEY, client TEXT NOT NULL, name TEXT NOT NULL,
  redirect_host TEXT NOT NULL, level TEXT NOT NULL, resource TEXT NOT NULL, created REAL NOT NULL, last_used REAL,
  revoked REAL, ended_by TEXT);
CREATE TABLE IF NOT EXISTS capp_tokens(sha256 TEXT PRIMARY KEY, connection INTEGER NOT NULL, kind TEXT NOT NULL,
  parent TEXT, created REAL NOT NULL, expires REAL, used REAL, replaced REAL, dropped REAL);
CREATE INDEX IF NOT EXISTS capp_token_connection ON capp_tokens(connection);
CREATE INDEX IF NOT EXISTS capp_token_parent ON capp_tokens(parent);
CREATE TABLE IF NOT EXISTS capp_receipts(id INTEGER PRIMARY KEY, connection INTEGER NOT NULL, ts REAL NOT NULL,
  tool TEXT NOT NULL, args_sha256 TEXT NOT NULL, request_id TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT,
  event_id INTEGER);
-- DevOps plan 5.4 (owner feature door_calls): a phone's own signing key, which it sends at enrollment with the HMAC
-- of the one-time value in the Mac's QR, and the owner key's certificate of it, which the Mac signs.
CREATE TABLE IF NOT EXISTS owner_device_signing(device TEXT PRIMARY KEY, key TEXT NOT NULL, binding TEXT NOT NULL,
  created REAL NOT NULL, statement TEXT, signature TEXT);
-- DevOps plan V12 (owner feature recovery_copy): the recovery code of the central vault, sealed on the owner's Mac to
-- a phone's own recovery key (owner_device_signing.recovery_key, which migrate adds), until that phone confirms that it
-- holds the code; then only the time it confirmed stays.
CREATE TABLE IF NOT EXISTS owner_device_recovery(device TEXT PRIMARY KEY, sealed TEXT, created REAL NOT NULL,
  held REAL);
-- F17, piece P1 (owner API 1.317): each statement about the list of the owner's devices (client-add, client-end) that
-- the central vault took through this hub, as it came. The list key of a device signs it and the hub makes none, so the
-- row is a record and no authority: the vault's own list says who is in it.
CREATE TABLE IF NOT EXISTS owner_client_statements(id INTEGER PRIMARY KEY, kind TEXT NOT NULL,
  statement TEXT NOT NULL UNIQUE, signature TEXT NOT NULL, saved TEXT NOT NULL, taken REAL NOT NULL);
-- Pings to the owner's devices (MOBILE-APP.md 9, owner feature push): the push token that each device gave, with its
-- seal key (sealed_push, a column that migrate adds), and one row for each ping. A ping row holds no text, and it is
-- sent once: queued, sending, then sent, failed, skipped or unknown. Kind `needs` names a Needs-you item in `item`;
-- kind `talk`, the manager's reply under a card (ping_reply), names that reply's row of need_talk there (not the
-- `reply` of MOBILE-APP.md 9, a kind that it plans for a report); kind `badge`, a push with only the number for the
-- app's icon, holds that number there (badge_look).
CREATE TABLE IF NOT EXISTS owner_device_push(device TEXT PRIMARY KEY, token TEXT NOT NULL, environment TEXT NOT NULL,
  updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS pings(id INTEGER PRIMARY KEY, device TEXT NOT NULL, kind TEXT NOT NULL,
  item INTEGER NOT NULL, db TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL, sent REAL, status INTEGER,
  error TEXT);
CREATE TABLE IF NOT EXISTS resource_grants(id INTEGER PRIMARY KEY, ts REAL NOT NULL, resource TEXT NOT NULL,
  agent TEXT NOT NULL, level TEXT, by TEXT NOT NULL, revision TEXT);
CREATE INDEX IF NOT EXISTS resource_grant_of ON resource_grants(resource, id);
-- The door's stage B, piece H-S (plan of 21 December 2026, 1a): the owner's record of a key that his Mac wrote into
-- a cluster's store, one row for the Needs-you item that asked for it (POST /ui/door/store-key, store_key_step).
-- agent, repo, store_kind, store, namespace and name are the request's own, copied at the step open and never
-- changed by the route. state: creating (open_id is the command that opened it) or made; secret (the key's reference),
-- remote (the store's item), statement and signature (the owner's signed record, which the door checks) are null
-- until made. One made row for each place in a store and for each item of a store. An agent that leaves team.json
-- takes its rows with it (AGENT_REMOVAL, settle_store_keys). target is the row's own copy of the rest of the request,
-- which goes when its last task ends (secret_waits_end): JSON {path, provider, region, organization, project} and
-- makes where the Mac made the key, written once at the step open; null in a row of before it.
CREATE TABLE IF NOT EXISTS store_keys(need INTEGER PRIMARY KEY, agent TEXT NOT NULL, repo TEXT NOT NULL,
  store_kind TEXT NOT NULL, store TEXT NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL,
  open_id TEXT NOT NULL, secret TEXT, remote TEXT, statement TEXT, signature TEXT, opened REAL NOT NULL, made REAL,
  updated REAL, target TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS store_key_place ON store_keys(repo, namespace, name) WHERE state='made';
CREATE UNIQUE INDEX IF NOT EXISTS store_key_remote ON store_keys(remote) WHERE state='made';
-- D143 (customer-keyed-tools design v5, 4): the owner's yes for one customer action of an agent, as resource_grants
-- keeps a grant: the action's hash that the owner's Give press bound (NULL: taken back), who gave it, and the revision
-- of the owner's files then. Nothing goes into team.json. An action is active while its hash equals the newest row's
-- (action_yes_hash).
CREATE TABLE IF NOT EXISTS action_yes(id INTEGER PRIMARY KEY, ts REAL NOT NULL, agent TEXT NOT NULL,
  action TEXT NOT NULL, hash TEXT, by TEXT NOT NULL, revision TEXT);
CREATE INDEX IF NOT EXISTS action_yes_of ON action_yes(agent, action, id);
-- D143 (design v5, 3.2.7): the salted hashes of each run of 12 characters of a customer's own words that a customer
-- action sent (its text fills), by person, and never the words: a returns value of a service that shares one of them
-- is dropped (action_answered). at: the last call that sent that run. A person's removal deletes their rows
-- (person_remove), and action_runs_sweep deletes a row ACTION_RUNS_DAYS after its last call. A table of before `at`
-- takes it in migrate, and so does the index action_run_at on it, which comes after that column.
CREATE TABLE IF NOT EXISTS action_runs(person INTEGER NOT NULL, hash TEXT NOT NULL, at REAL NOT NULL,
  PRIMARY KEY(person, hash));
-- The release channel (PRODUCT.md 4.2 and 4.3 name both tables). `entitlement` holds one row: this fleet's
-- subscription as the website issued it, carried and never enforced. `releases` holds one row for each release
-- this fleet learned about, with the update run that came of it. Founderizer for Teams reads the row (teams_on), with
-- three columns that migrate() adds: `ended` and `ended_word`, the channel's signed word that the licence of `token`
-- ended, and `renews`, what the platform said last with that token.
CREATE TABLE IF NOT EXISTS entitlement(id INTEGER PRIMARY KEY CHECK(id=1), fleet TEXT NOT NULL, token TEXT,
  plan TEXT, until REAL, machines INTEGER, agents INTEGER, verified INTEGER NOT NULL DEFAULT 0,
  stored REAL NOT NULL, channel_said TEXT, channel_at REAL);
CREATE TABLE IF NOT EXISTS releases(id INTEGER PRIMARY KEY, seen REAL NOT NULL, revision TEXT NOT NULL,
  version TEXT, notes TEXT, minimum TEXT, hold INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL, step TEXT,
  says TEXT, pinned TEXT, reached TEXT, started REAL, finished REAL, automatic INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS release_revision ON releases(revision);
-- Owner feature central_vault: one key or login of the owner's, sealed by the central vault to one machine's pinned
-- vault key, on its way into that machine's own store. The hub carries the sealed copy and cannot open it;
-- `recipient` is the pin it was sealed to, `sha256` the copy's checksum, and the copy itself is dropped when the
-- delivery ends, as a sealed handover's is. Rows from before 2 November 2026 can be the owner app's own copies
-- (secret_deliveries, removed then).
CREATE TABLE IF NOT EXISTS deposits(id INTEGER PRIMARY KEY, login TEXT NOT NULL, machine TEXT NOT NULL,
  agent TEXT NOT NULL, recipient TEXT NOT NULL, sha256 TEXT NOT NULL, ciphertext TEXT, request_id TEXT NOT NULL,
  created REAL NOT NULL, released REAL, verified REAL, finished REAL, ok INTEGER, result TEXT);
CREATE INDEX IF NOT EXISTS deposit_of ON deposits(login, machine, id);
-- Owner feature central_vault: one secret that no agent of a machine holds any more, which the hub asks that
-- machine's vault to take out of its own store. The reconciler makes one only for a secret the central vault holds
-- and the hub delivered there. It names a reference, never a value.
CREATE TABLE IF NOT EXISTS withdrawals(id INTEGER PRIMARY KEY, login TEXT NOT NULL, machine TEXT NOT NULL,
  agent TEXT NOT NULL, created REAL NOT NULL, released REAL, finished REAL, ok INTEGER, result TEXT);
CREATE INDEX IF NOT EXISTS withdrawal_of ON withdrawals(login, machine, id);
-- Plan 04, S5: what the vault broker of a Linux server signed an agent in to, in the agent's own browser, by login: the
-- origins of the sign-in's top-level pages and the cookies of other sites that it set or changed (names, never a
-- value), and the task of its last sign-in. signin_clear_sweep sends the clear when the agent's grant ends.
CREATE TABLE IF NOT EXISTS signin_records(agent TEXT NOT NULL, login TEXT NOT NULL, task INTEGER, origins TEXT NOT NULL,
  cookies TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY(agent, login));
-- Owner feature secret_replace: the value of one reference that the owner replaced in the central vault (the vault's
-- signed replace): when the hub knew it, the newest delivery that there was then (`after`), the checksum of the
-- owner's sealed copy, and the fingerprints of the value that the central vault holds since, as that vault named
-- them. A delivery up to `after`, and one that was made before `at`, holds the old value. Never a value.
CREATE TABLE IF NOT EXISTS secret_values(login TEXT PRIMARY KEY, at REAL NOT NULL, after INTEGER NOT NULL,
  sha256 TEXT NOT NULL, prints TEXT NOT NULL);
-- Unused since 24 October 2026, when Targets left the hub (the owner rejected them): nothing writes or reads the
-- three tables below any more. They stay as they are, with whatever a hub already holds in them, so that no database
-- changes its shape. `placements` was one key that a machine's vault placed into a target of the owner's, or one
-- check of what a target held. Never a value.
CREATE TABLE IF NOT EXISTS placements(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, task INTEGER, attempt INTEGER,
  request_id TEXT NOT NULL, op TEXT NOT NULL, login TEXT, target TEXT NOT NULL, name TEXT, machine TEXT NOT NULL,
  carrier TEXT NOT NULL, spec TEXT NOT NULL, created REAL NOT NULL, released REAL, checked REAL, verified INTEGER,
  present INTEGER, was TEXT, place_where TEXT, then_code INTEGER, unknown REAL, finished REAL, ok INTEGER,
  result TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS placement_request ON placements(agent, request_id);
CREATE INDEX IF NOT EXISTS placement_of ON placements(target, id);
-- Unused as well: `place_codes` was the SHA-256 of a target host's one-line setup code, and `place_hosts` what that
-- line left behind on the host. Neither holds a key or a value.
CREATE TABLE IF NOT EXISTS place_codes(id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, machine TEXT NOT NULL,
  host TEXT NOT NULL, port INTEGER NOT NULL, user TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
  used REAL, canceled REAL, address TEXT);
CREATE TABLE IF NOT EXISTS place_hosts(machine TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
  user TEXT NOT NULL, line_sha256 TEXT NOT NULL, program_sha256 TEXT, address TEXT, updated REAL NOT NULL,
  PRIMARY KEY(machine, host, port, user));
CREATE TABLE IF NOT EXISTS faults(sig TEXT PRIMARY KEY, kind TEXT NOT NULL, program TEXT NOT NULL,
  name TEXT NOT NULL, frames TEXT NOT NULL, errno INTEGER, http INTEGER, count INTEGER NOT NULL,
  first REAL NOT NULL, last REAL NOT NULL, code TEXT NOT NULL);
-- F17 design A, Setup's piece SP1 (server_made_keep): one server that a client of the owner's made at a provider, as
-- the statement server-made that the client's key signed, with that key and its `by` (SHA-256 of its 65 bytes). The
-- hub keeps text and signature as they came and proves nothing with them. The server's name is in `statement` alone,
-- as it was signed: no column has a name that a rename would have to move. One row for each server and signer.
CREATE TABLE IF NOT EXISTS server_made(statement TEXT NOT NULL, signature TEXT NOT NULL, key TEXT NOT NULL,
  by TEXT NOT NULL, provider TEXT NOT NULL, id TEXT NOT NULL, use TEXT NOT NULL, received REAL NOT NULL,
  UNIQUE(provider, id, by));
CREATE INDEX IF NOT EXISTS server_made_by ON server_made(by);
-- The `by` of each key whose client said that it moved the records of its own files (server_made_swept_keep).
CREATE TABLE IF NOT EXISTS server_made_swept(by TEXT PRIMARY KEY, received REAL NOT NULL);
-- Agent artifacts (stage 1, piece 1 step A; dormant while pages_open() is false): each artifact has one keeper and
-- its own numeric id (PG-<id>), versions with own-file totals for Teams D97, files stored under ~/.fleet/pages by
-- SHA-256, declared typed lists, rows, audit record, message links, and share grants (room for Teams people in stage 2).
CREATE TABLE IF NOT EXISTS pages(id INTEGER PRIMARY KEY, keeper TEXT NOT NULL, name TEXT NOT NULL,
  title TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL, ended REAL,
  current_version INTEGER NOT NULL DEFAULT 0, made_by INTEGER, removed REAL,
  epoch INTEGER NOT NULL DEFAULT 0, layout_locked INTEGER NOT NULL DEFAULT 0, blueprint_id TEXT, schema_sha256 TEXT,
  content_rev INTEGER NOT NULL DEFAULT 0, content_updated REAL NOT NULL DEFAULT 0, parts TEXT NOT NULL DEFAULT '');
CREATE UNIQUE INDEX IF NOT EXISTS pages_keeper_name ON pages(keeper, name);
CREATE INDEX IF NOT EXISTS pages_keeper_updated ON pages(keeper, updated DESC);
CREATE TABLE IF NOT EXISTS page_versions(id INTEGER PRIMARY KEY, page INTEGER NOT NULL, version INTEGER NOT NULL,
  total_bytes INTEGER NOT NULL, own_bytes INTEGER NOT NULL, own_files INTEGER NOT NULL,
  made_by INTEGER, created REAL NOT NULL, kit_sha256 TEXT NOT NULL,
  kit_major INTEGER NOT NULL DEFAULT 1, blueprint_version TEXT, shipped_schema_sha256 TEXT, blueprint_sha256 TEXT,
  blueprint_sig TEXT, blueprint_key_id TEXT,
  min_content_rev INTEGER NOT NULL DEFAULT 0, max_content_rev INTEGER NOT NULL DEFAULT 0, permission_sha256 TEXT,
  script_hashes TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS page_versions_page_ver ON page_versions(page, version);
CREATE TABLE IF NOT EXISTS page_files(version_id INTEGER NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
  size INTEGER NOT NULL, PRIMARY KEY(version_id, path));
CREATE INDEX IF NOT EXISTS page_files_sha256 ON page_files(sha256);
-- The one version of an artifact that waits for a person's yes (page_version_hold). Its files stand in page_versions
-- and page_files, as those of each version, so each step that keeps files keeps these too. What else it changes stands
-- only here until the yes (page_version_yes): the title, and the lists of its page.json as {name: [kind, value_type,
-- spec]}, NULL when it names none and each list stays. why: the words that say why a person decides. moved: how often
-- the artifact went to another keeper since, which a new name of the keeper does not change (pages_move_keeper).
CREATE TABLE IF NOT EXISTS page_waits(page INTEGER PRIMARY KEY, version INTEGER NOT NULL, title TEXT NOT NULL,
  lists TEXT, why TEXT NOT NULL, created REAL NOT NULL, moved INTEGER NOT NULL DEFAULT 0);
-- The kits that the kept versions were written with, whole (page_versions.kit_sha256): the list of a kit's files, and
-- their bytes in base64. ~/.fleet/page-kits serves them; this is where they come back from (page_kits_mend), because
-- the records go through each copy, restore and rollback, also through a release that knows nothing of a kept kit.
CREATE TABLE IF NOT EXISTS page_kits(kit_sha256 TEXT PRIMARY KEY, manifest_json TEXT NOT NULL,
  files_json TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS page_lists(page INTEGER NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
  value_type TEXT NOT NULL, spec TEXT NOT NULL DEFAULT '{}', revision INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(page, name));
-- What the hub knows of a row and of each entry of the record about it, beside the value and its writer. A fact that it
-- does not know is NULL, and no step guesses it for a row of before the column.
--   channel: the way in, by the route of the request and never by what the request says: 'page' (page code), 'native'
--     (a control that Founderizer draws), 'agent' (a tool of an agent's session), 'person_mcp' (a person's AI program).
--   taint: 'external_untrusted' for a value that is outside text, or of which nobody knows that it is not. '' only for
--     one that the hub knows to be clean. So the default is the mark. origin: the source that the value came from.
--   open_app: the open app that the write came through, or the session or connection that stands in its place.
--   first_made: when the row was first made. An edit, a removal and an undo keep it, so `updated` never stands for it.
--     The record has it for a removed row, so a key that comes back after the cleaning of its entries (page_sweep) is a
--     new row, made then. That opens nothing: whoever puts it back can write a new row there with any key.
--     fields_made: {field: time} as JSON, only for the fields that are younger than their row, so NULL says that each
--     field is as old as the row. "Only new items" of the field due is then one comparison in SQL, which an unknown
--     time never passes: COALESCE(json_extract(fields_made, '$."due"'), first_made) >= ?
--   slot_id, policy_rev, root_event_id, hop_count: the lane, its policy and the chain of wakes, for a later release.
--   hub_row_id: the hub's own random id of the row, for a reader who may not see its key.
CREATE TABLE IF NOT EXISTS page_rows(page INTEGER NOT NULL, list TEXT NOT NULL, key TEXT NOT NULL,
  value TEXT NOT NULL, by TEXT NOT NULL, hand TEXT, made_by INTEGER, updated REAL NOT NULL,
  revision INTEGER NOT NULL, struck INTEGER NOT NULL DEFAULT 0, task INTEGER, about INTEGER,
  slot_id TEXT, policy_rev INTEGER NOT NULL DEFAULT 1, taint TEXT NOT NULL DEFAULT 'external_untrusted',
  root_event_id TEXT, hop_count INTEGER NOT NULL DEFAULT 0, hub_row_id TEXT,
  channel TEXT, origin TEXT, open_app TEXT, first_made REAL, fields_made TEXT,
  PRIMARY KEY(page, list, key));
CREATE INDEX IF NOT EXISTS page_rows_made_by ON page_rows(made_by) WHERE made_by IS NOT NULL;
CREATE INDEX IF NOT EXISTS page_rows_person ON page_rows(by) WHERE by GLOB 'P-*';
CREATE TABLE IF NOT EXISTS page_record(id INTEGER PRIMARY KEY, page INTEGER NOT NULL, list TEXT NOT NULL,
  key TEXT NOT NULL, op TEXT NOT NULL, value TEXT NOT NULL, by TEXT NOT NULL, hand TEXT,
  made_by INTEGER, at REAL NOT NULL, revision INTEGER NOT NULL, task INTEGER, about INTEGER,
  slot_id TEXT, policy_rev INTEGER NOT NULL DEFAULT 1, taint TEXT NOT NULL DEFAULT 'external_untrusted',
  root_event_id TEXT, hop_count INTEGER NOT NULL DEFAULT 0, hub_row_id TEXT,
  channel TEXT, origin TEXT, open_app TEXT, first_made REAL, fields_made TEXT);
CREATE INDEX IF NOT EXISTS page_record_page ON page_record(page, id);
-- the newest entry of one row, which knows when a row that went was first made (page_first_made)
CREATE INDEX IF NOT EXISTS page_record_key ON page_record(page, list, key);
CREATE INDEX IF NOT EXISTS page_record_by ON page_record(page, by, made_by, id);
CREATE INDEX IF NOT EXISTS page_record_made_by ON page_record(made_by) WHERE made_by IS NOT NULL;
CREATE INDEX IF NOT EXISTS page_record_person ON page_record(by) WHERE by GLOB 'P-*';
-- the entries of an age, which page_sweep deletes each hour: a range of this index, never a read of every entry
CREATE INDEX IF NOT EXISTS page_record_at ON page_record(at);
CREATE TABLE IF NOT EXISTS page_links(page INTEGER NOT NULL, report INTEGER NOT NULL,
  created REAL NOT NULL, PRIMARY KEY(page, report));
CREATE INDEX IF NOT EXISTS page_links_report ON page_links(report);
-- The shares of before artifacts opened. No reader takes a row as a right, and each start ends them (page_shares_end).
CREATE TABLE IF NOT EXISTS page_shares(id INTEGER PRIMARY KEY, page INTEGER NOT NULL, agent TEXT,
  person INTEGER, level TEXT NOT NULL, created REAL NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS page_shares_agent ON page_shares(page, agent) WHERE agent IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS page_shares_person ON page_shares(page, person) WHERE person IS NOT NULL;
CREATE INDEX IF NOT EXISTS page_shares_by_person ON page_shares(person) WHERE person IS NOT NULL;
-- every share of an artifact, also one of a later release that names neither an agent nor a person (pages_judged)
CREATE INDEX IF NOT EXISTS page_shares_page ON page_shares(page);
-- Spaces, slice 0: the one writer class of each list of an artifact with pages.epoch >= 1. slot_id names the lane for
-- ever: a lane that goes leaves its slot_id in page_tombstones (page_lanes_drop), and no later lane takes it.
CREATE TABLE IF NOT EXISTS page_lanes(
  page INTEGER NOT NULL,
  slot_id TEXT NOT NULL UNIQUE,
  list TEXT NOT NULL,
  policy_rev INTEGER NOT NULL DEFAULT 1,
  writer_class TEXT NOT NULL CHECK(writer_class IN ('agent','human','mirror')),
  writer_agent TEXT,
  source_grant TEXT,
  max_age_sec INTEGER,
  audience_scope TEXT NOT NULL CHECK(audience_scope IN ('space','restricted')),
  schema_sha256 TEXT NOT NULL,
  slot_revision INTEGER NOT NULL DEFAULT 0,
  mirror_issued_seq INTEGER NOT NULL DEFAULT 0,
  mirror_applied_seq INTEGER NOT NULL DEFAULT 0,
  updated REAL NOT NULL,
  PRIMARY KEY(page, list),
  CHECK(
    (writer_class = 'agent'  AND writer_agent IS NOT NULL AND source_grant IS NULL) OR
    (writer_class = 'human'  AND writer_agent IS NULL     AND source_grant IS NULL) OR
    (writer_class = 'mirror' AND writer_agent IS NULL     AND source_grant IS NOT NULL
      AND max_age_sec IS NOT NULL AND max_age_sec > 0 AND audience_scope = 'restricted')
  ));
CREATE INDEX IF NOT EXISTS page_lanes_writer ON page_lanes(writer_agent) WHERE writer_agent IS NOT NULL;
CREATE INDEX IF NOT EXISTS page_lanes_source ON page_lanes(source_grant) WHERE source_grant IS NOT NULL;
-- What an artifact with pages.epoch >= 1 had and never gets again: its own id once it is removed, the name of a list
-- that a version dropped, the slot_id of a lane that went. ref is the id, the name or the slot_id as text.
CREATE TABLE IF NOT EXISTS page_tombstones(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK(kind IN ('page','list','slot')),
  page INTEGER NOT NULL,
  ref TEXT NOT NULL,
  deleted_at REAL NOT NULL,
  UNIQUE(kind, page, ref));
-- a slot_id is spent for the whole fleet, so each new lane looks it up without its artifact (PAGE_KEPT_TRIGGERS)
CREATE INDEX IF NOT EXISTS page_tombstones_slot ON page_tombstones(ref) WHERE kind='slot';
-- The kept byte counts of the artifacts (page_usage_add, in the transaction of each write that moves them): one row for
-- each artifact and writer (page_writer), the versions' bytes and the floors on the keeper's row
-- (PAGE_FLOOR_BYTES for the artifact, PAGE_VERSION_FLOOR for each kept version), and one row of the fleet's totals
-- (page 0, by ''). Keyed by the artifact and never by an agent; and no limit reads a sum of a whole table.
CREATE TABLE IF NOT EXISTS page_usage(page INTEGER NOT NULL, by TEXT NOT NULL,
  version_bytes INTEGER NOT NULL DEFAULT 0, row_bytes INTEGER NOT NULL DEFAULT 0,
  record_bytes INTEGER NOT NULL DEFAULT 0, floor_bytes INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(page, by)) WITHOUT ROWID;
-- All bytes of the artifacts that one agent keeps, whoever wrote them (page_keeper_add, with page_usage): the one read
-- of the agent's limit. One row for each agent, renamed with it (AGENT_COLUMNS) and moved with its artifacts when it is
-- removed (pages_move_keeper). No key on the name: a rename onto the name of a gone agent whose artifacts stayed keeps
-- both rows, and the agent's total is their sum, read by page_keeper_bytes_agent.
CREATE TABLE IF NOT EXISTS page_keeper_bytes(agent TEXT NOT NULL, bytes INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS page_keeper_bytes_agent ON page_keeper_bytes(agent);
-- Living Company canvas node coordinates (feature company_layout): kept in SQLite with its own route rather than
-- team.json (zero git commit churn) or /ui/state (zero poll bloat). Follows agent rename and delete.
CREATE TABLE IF NOT EXISTS company_layout(agent TEXT PRIMARY KEY, x REAL NOT NULL, y REAL NOT NULL,
  updated REAL NOT NULL) WITHOUT ROWID;
-- The backlog pack (spec A-204, hub/backlog.py): a team's planned items B-<id>, kept on their keeper's board, with
-- their typed links, sticky notices and bounded record. 'blocked' is derived, never stored. keeper and assignee follow
-- a rename (AGENT_COLUMNS) and move when the agent goes (backlog_move_keeper). The texts are internal notes: no
-- customer text (rules/backlog.md), and the details of notices and events hold refs, states and agent names only.
CREATE TABLE IF NOT EXISTS backlog_items(id INTEGER PRIMARY KEY, slug TEXT, title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '', done_when TEXT NOT NULL DEFAULT '', state TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'board', priority TEXT NOT NULL DEFAULT 'p2', keeper TEXT NOT NULL, assignee TEXT,
  lane TEXT NOT NULL DEFAULT '', wave TEXT NOT NULL DEFAULT '', wip_group TEXT NOT NULL DEFAULT '', due_at REAL,
  recheck_at REAL, decision_reason TEXT NOT NULL DEFAULT '', had_blocker INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL DEFAULT 1, created REAL NOT NULL, updated REAL NOT NULL, created_by TEXT NOT NULL,
  updated_by TEXT NOT NULL, closed_at REAL);
CREATE INDEX IF NOT EXISTS idx_backlog_keeper_state ON backlog_items(keeper, state, priority, id);
CREATE INDEX IF NOT EXISTS idx_backlog_assignee_state ON backlog_items(assignee, state);
CREATE UNIQUE INDEX IF NOT EXISTS idx_backlog_wip_active ON backlog_items(keeper, wip_group)
  WHERE state = 'active' AND wip_group != '';
CREATE INDEX IF NOT EXISTS idx_backlog_clocks ON backlog_items(due_at, recheck_at)
  WHERE state IN ('queued','active','parked');
CREATE UNIQUE INDEX IF NOT EXISTS idx_backlog_slug_live ON backlog_items(keeper, slug)
  WHERE slug IS NOT NULL AND state NOT IN ('done','dropped');
CREATE INDEX IF NOT EXISTS idx_backlog_fleet_dnb ON backlog_items(scope, state)
  WHERE scope = 'fleet' AND state = 'do_not_build';
CREATE TABLE IF NOT EXISTS backlog_links(id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL, relation TEXT NOT NULL,
  target_kind TEXT NOT NULL, target_ref TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', created REAL NOT NULL,
  created_by TEXT NOT NULL, UNIQUE(item_id, relation, target_kind, target_ref));
CREATE INDEX IF NOT EXISTS idx_backlog_links_item ON backlog_links(item_id);
CREATE INDEX IF NOT EXISTS idx_backlog_links_target ON backlog_links(target_kind, target_ref);
CREATE TABLE IF NOT EXISTS backlog_notices(item_id INTEGER NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL,
  at REAL NOT NULL, PRIMARY KEY(item_id, kind));
CREATE TABLE IF NOT EXISTS backlog_events(id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL, at REAL NOT NULL,
  by TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_backlog_events_item ON backlog_events(item_id, id DESC);
-- A project's readiness record (hub/readiness.py, G-19 step 5): one row for each (project, environment, job), in the
-- columns of the DevOps teams' readiness.csv in their order. state is "ready", "blocked: <next step>" or
-- "n/a: <reason>" (project_routing.form_problem refuses any other), and the evidence of a ready row carries a UTC
-- time. The agents' names are words of the CSV, as a DevOps team wrote them: no rename follows them. checked_by is
-- the agent whose write brought the row ("hub" for the hub's own check), and source the sha256 of the team's file
-- that it came from, kept whole in kv (readiness_file:...).
CREATE TABLE IF NOT EXISTS readiness_rows(project TEXT NOT NULL, environment TEXT NOT NULL, job TEXT NOT NULL,
  responsible TEXT NOT NULL DEFAULT '', backup TEXT NOT NULL DEFAULT '', access TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, owner_only TEXT NOT NULL DEFAULT '',
  checked_by TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', updated REAL NOT NULL,
  PRIMARY KEY(project, environment, job)) WITHOUT ROWID;
-- Each agent's own read of a readiness row (hub/readiness.py readiness_reads): one per project, environment, job, agent
-- and repository (repo: the one that the hub read; '' for a read of no repository's, which is the row's environment's
-- when that is a repository), so the primary's and the backup's reads are two records and neither write replaces the
-- other, and a scope that maps several repositories has a read of each (readiness_row_repos). A build read
-- keeps its target: the workflow that the row named, its id, the commit and the run that it read, and the number of the
-- hub's reading of the repository that it was made with (readiness_target_problem).
CREATE TABLE IF NOT EXISTS readiness_agent_reads(project TEXT NOT NULL, environment TEXT NOT NULL, job TEXT NOT NULL,
  agent TEXT NOT NULL, repo TEXT NOT NULL DEFAULT '', at REAL NOT NULL, updated REAL NOT NULL,
  evidence TEXT NOT NULL DEFAULT '', workflow TEXT NOT NULL DEFAULT '', workflow_id INTEGER, sha TEXT NOT NULL DEFAULT '',
  run INTEGER, reading INTEGER,
  PRIMARY KEY(project, environment, job, agent, repo)) WITHOUT ROWID;
-- Review verdicts (step R1 of the review plan of 20 December 2026, hub/tasks.py "review verdicts"): each review task,
-- the PR and the exact head that it reads (review_task_open; R2's rota opens them); each verdict of one (review_verdict,
-- one for each task and each agent of a head), with whether it counts and why; and the trial: for each PR and head, what each rule of
-- reviews.required would give now, which the owner's cards read.
CREATE TABLE IF NOT EXISTS review_tasks(task INTEGER PRIMARY KEY, repo TEXT NOT NULL, pr INTEGER NOT NULL,
  head TEXT NOT NULL, branch TEXT NOT NULL, lines INTEGER NOT NULL, files TEXT NOT NULL, protected INTEGER NOT NULL,
  build_task INTEGER, lead TEXT, builder TEXT, created REAL NOT NULL, commits TEXT, pushers TEXT, base TEXT,
  older TEXT, changes TEXT, owners TEXT, said TEXT);
CREATE INDEX IF NOT EXISTS review_task_head ON review_tasks(repo, pr, head);
CREATE TABLE IF NOT EXISTS review_verdicts(id INTEGER PRIMARY KEY, task INTEGER NOT NULL UNIQUE, repo TEXT NOT NULL,
  pr INTEGER NOT NULL, head TEXT NOT NULL, agent TEXT NOT NULL, verdict TEXT NOT NULL, findings TEXT NOT NULL,
  counts INTEGER NOT NULL, why TEXT NOT NULL, started REAL, at REAL NOT NULL, tokens INTEGER, maker TEXT, kind TEXT,
  UNIQUE(repo, pr, head, agent));
CREATE TABLE IF NOT EXISTS review_trial(repo TEXT NOT NULL, pr INTEGER NOT NULL, head TEXT NOT NULL,
  rule TEXT NOT NULL, one_small_two_rest TEXT NOT NULL, two_all TEXT NOT NULL, lines INTEGER NOT NULL,
  small INTEGER NOT NULL, updated REAL NOT NULL, by_kind TEXT, PRIMARY KEY(repo, pr, head));
-- Review rounds (kit item W1-6, hub/tasks.py "review rounds"): for each PR, its newest head, the head that a 'changes'
-- verdict or a CI failure sent back, and two counters; each event once, by its key.
CREATE TABLE IF NOT EXISTS review_rounds(repo TEXT NOT NULL, pr INTEGER NOT NULL, head TEXT NOT NULL,
  sent_back TEXT NOT NULL DEFAULT '', redone_count INTEGER NOT NULL DEFAULT 0,
  dead_end_blocks INTEGER NOT NULL DEFAULT 0, updated REAL NOT NULL, PRIMARY KEY(repo, pr));
CREATE TABLE IF NOT EXISTS review_round_events(repo TEXT NOT NULL, pr INTEGER NOT NULL, head TEXT NOT NULL,
  kind TEXT NOT NULL, key TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY(repo, pr, key));
-- Every agent that ever held write or deploy on a repository (B-374, hub/github.py "who could ever write"). It only
-- grows: no row is deleted, also not when the agent loses the access or leaves. No unique key, because a rename moves
-- an agent's rows (AGENT_COLUMNS) and may move them onto those of an earlier agent of the new name.
CREATE TABLE IF NOT EXISTS repo_writers(repo TEXT NOT NULL COLLATE NOCASE, agent TEXT NOT NULL, since REAL NOT NULL,
  source TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS repo_writers_repo ON repo_writers(repo, agent);
-- Each change of what an agent holds (B-1543, hub/team_changes.py "the numbered record of each change of access"). The
-- id is the number of the change: it only rises, and no row is deleted, also not when the agent leaves. source: "team"
-- (team.json), "profile" (a login that the agent's profile lists) or "gap" (what came before is not known, for every
-- agent: agent and resource are NULL). was and level: the level before and after, NULL for no hold. revision: the
-- commit of the configuration that made the change, and ts its time.
CREATE TABLE IF NOT EXISTS hold_changes(id INTEGER PRIMARY KEY, ts REAL NOT NULL, agent TEXT, source TEXT NOT NULL,
  resource TEXT, was TEXT, level TEXT, revision TEXT NOT NULL);

"""
TOOL_KINDS = ("read", "edit", "delete", "move", "search", "execute", "think", "fetch", "other")
EFFECTFUL = ("execute", "edit", "delete", "move", "other")
UUID_TEXT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


# ---------------------------------------------------------------- a read of the state from one moment, without LOCK
#
# GET /ui/state reads the whole state for each open Mac app every 3 seconds, and it read it under LOCK: every other
# caller of the hub waited until it was done. On the first fleet's hub that block still took about 15 ms after the
# changes of 10 and 11 November 2026, for its statements and the fetching of their rows. The records are in WAL mode
# (wal_on, main), so a second connection can read them as they were at one moment while the writers go on. A read of the
# state takes LOCK for that moment only (state_moment), and reads the rest from its own read-only connection with no
# lock held. The phone's read, GET /ui/mobile, reads its rows the same way (Handler.ui_mobile).

class Snapshot(threading.local):
    """What one thread reads while it builds the state from its own moment (state_moment): the read connection, whose
    transaction holds the records as they were at that moment, the team as it was then, and (the change token, the
    time) of that moment. q, q1, read_rows and read_row read through conn, and team_read gives team. All are None in
    every other thread, and in this one before and after."""
    conn = None
    team = None
    moment = None
    external_pending = False


SNAP = Snapshot()
READERS = {"db": None, "path": None, "turn": 0, "idle": [], "told": None}   # readers_for: read connections of DB
READERS_LOCK = threading.Lock()         # held only while READERS changes, never with LOCK
READERS_KEPT = 16                       # idle read connections kept open: more than the reads of the state, of the
                                        # phone's page (Handler.ui_mobile) and db_read at one time; a read beyond them
                                        # opens its own
# The most bytes that the WAL file keeps after SQLite starts it again from its beginning. While reads of the state
# follow each other with no gap, a writer cannot start it again, and it grows; it does not get smaller by itself after.
WAL_MOST = 64 * 1024 * 1024


def wal_on():
    """The records of DB in WAL mode, which their file keeps from then on: (True, None), or (False, why not). In WAL
    mode a reader holds no lock that a writer waits for, so a read connection can read them while the hub writes
    (state_moment). In the journal mode that they had before, a reader's shared lock stopped every commit, and with it
    the writer that held LOCK. Records that SQLite does not switch stay as they are, for example when another process
    holds them open or when they are in memory. Then the hub reads the state under LOCK, as before, and its log says
    why."""
    try:
        mode = str(DB.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower()
    except sqlite3.Error as e:
        return False, str(e)
    if mode != "wal":
        return False, f"SQLite kept the journal mode {mode}"
    # A setting of this connection, not of the file: it is set again at each start. Only the WAL file's size depends
    # on it, so the records are in WAL mode whether or not it takes.
    with contextlib.suppress(sqlite3.Error):
        DB.execute(f"PRAGMA journal_size_limit={WAL_MOST}").fetchone()
    return True, None


def wal_file():
    """True when DB's records are a file in WAL mode, which a connection of its own can read while DB writes."""
    try:
        with LOCK:
            main = [r for r in DB.execute("PRAGMA database_list").fetchall() if r[1] == "main"]
            mode = str(DB.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    except (sqlite3.Error, AttributeError, TypeError):
        return False
    return bool(main and main[0][2]) and mode == "wal"


def secure_delete_on():
    """Text that the hub clears or deletes is written over in the tables of the records' file (PRAGMA secure_delete),
    whatever this build of SQLite does by itself: person_remove clears a person's words, and a copy of the file must
    not hold them in space that SQLite gave back. Not covered: the write-ahead file until SQLite starts it again, and
    the history index's own storage until SQLite merges its parts. A setting of this connection, not of the file, so
    main() sets it at each start. True when SQLite says that it is on."""
    try:
        return DB.execute("PRAGMA secure_delete=ON").fetchone()[0] == 1
    except (sqlite3.Error, TypeError):
        return False


def readers_for(path):
    """Read connections of the records at `path`, for DB as it is now, or none at all with None. main() calls it once
    the records are in WAL mode (wal_on): a reader of records in another journal mode would hold back every writer. A
    connection open from before is closed, and a busy one is closed when it comes back (reader_back). Records that are
    no file in WAL mode get none either (wal_file): a connection of its own to an in-memory database opens another,
    empty one, and db_read and a read of the state then read under LOCK."""
    if path is not None and not wal_file():
        path = None
    with READERS_LOCK:
        idle = READERS["idle"]
        READERS.update(db=DB if path else None, path=path, turn=READERS["turn"] + 1, idle=[], told=None)
    for conn in idle:
        conn.close()


def reader():
    """(a read connection of DB's records, the turn of readers_for that it is for), an idle one when there is one, or
    None when DB has none: readers_for was not called for this DB (records not in WAL mode, a test's own database)."""
    with READERS_LOCK:
        if READERS["path"] is None or READERS["db"] is not DB:
            return None
        turn = READERS["turn"]
        if READERS["idle"]:
            return READERS["idle"].pop(), turn
        path = READERS["path"]
    conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")    # a write through it fails, and so it can never join the writers' work
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()     # its schema now, not in the moment
    except BaseException:
        conn.close()
        raise
    return conn, turn


def reader_back(conn, turn):
    """A read connection whose read has ended: kept for the next read when it is of the turn of now (reader gives none
    while DB is another), else closed."""
    with READERS_LOCK:
        if turn == READERS["turn"] and len(READERS["idle"]) < READERS_KEPT:
            READERS["idle"].append(conn)
            return
    conn.close()


def team_read():
    """TEAM, or in a read of the state the copy of it that its moment took (SNAP), so that the team goes with the rows.
    Every reader of TEAM that a read of the state reaches reads it through here: agents, chat_apps, setting and
    unplaced."""
    return TEAM if SNAP.team is None else SNAP.team


@contextlib.contextmanager
def team_as(team):
    """Run reads in this thread as if `team` were team.json (used to check licence_users before committing a
    candidate team.json edit such as contacts.v2 or chat_apps)."""
    prev = SNAP.team
    SNAP.team = team
    try:
        yield
    finally:
        SNAP.team = prev


@contextlib.contextmanager
def state_moment(quiet=False):
    """The records, the change token, the clock and the team as they were at one moment, for a read of the state.
    Yields (the change token, the time) of that moment.

    With a read connection (reader), LOCK is held for that moment only. Every writer commits under LOCK, and the change
    token counts each commit after it (counted), so the read transaction that starts then holds every row that the
    token counts, and none that it does not. The team is copied in the same moment: apply_team replaces the values of
    TEAM and changes none of them in place, and each of its callers that was read on 11 November 2026 runs under LOCK
    (the owner's commands, the agents' tools through call_tool, the tick and POST /join), so the copy is the team that
    went with those rows. No test holds this: a caller with no lock would let one read show the team of another moment
    beside its rows, as the block before this could, which read TEAM again at each use.
    Then this thread reads from that transaction, with no lock held (SNAP), and the writers go on: what
    they commit from then on is in the next read, and moves the token past the one of this read, so an app that waits
    with it reads again. Without a read connection, or when its read cannot start, the whole read holds LOCK, as every
    read of the state did before 11 November 2026. Inside a moment of its own thread it is that moment. `quiet`: a read
    that must write nothing (the review poster's verdict socket) only prints why its own read could not start, and
    leaves no line in the hub's log."""
    if SNAP.conn is not None:
        yield SNAP.moment
        return
    got = None
    try:
        got = reader()
        if got is not None:
            try:
                with LOCK:
                    got[0].execute("BEGIN")
                    got[0].execute("SELECT count(*) FROM sqlite_master").fetchone()     # the read begins: the moment
                    (token, ext), at, team = change_state(), now(), dict(TEAM)
                    ext_pending = CURSOR_RECORDED != ext
            except BaseException:
                got[0].close()
                raise
    except sqlite3.Error as e:
        got = None
        told = "told_quiet" if quiet else "told"    # a quiet read does not use up the log line of the next read
        if READERS.get(told) != str(e):         # once for each new reason, not at each read
            READERS[told] = str(e)
            said = f"a read of the state could not start its own read of the records, so it held the hub's lock for " \
                   f"all of it: {e}"
            print("WARNING: " + said, flush=True)
            if not quiet:
                with contextlib.suppress(sqlite3.Error):    # records that refuse a read can refuse this write too
                    log("hub", said)
    if got is None:
        with LOCK:
            (token, ext), at = change_state(), now()
            prev = SNAP.external_pending
            SNAP.external_pending = CURSOR_RECORDED != ext
            try:
                yield token, at
            finally:
                SNAP.external_pending = prev
        return
    conn, turn = got
    SNAP.conn, SNAP.team, SNAP.moment, SNAP.external_pending = conn, team, (token, at), ext_pending
    try:
        yield token, at
    finally:
        SNAP.conn = SNAP.team = SNAP.moment = None
        SNAP.external_pending = False
        try:
            conn.execute("ROLLBACK")            # it read only: this ends its read transaction
        except sqlite3.Error:
            conn.close()
        else:
            reader_back(conn, turn)


# ---------------------------------------------------------------- the long waits' wake-up (R12)
#
# The long waits of the helpers, the bridge, a hook and a tool call (Handler.events, Handler.bridge_out,
# Handler.hook_permission, job_wait, deliver_outputs) read their rows again every 0.3 or 0.5 seconds, each time under
# LOCK, whether anything had changed or not: forty such waits made about a hundred reads a second on a hub that did
# nothing. Now a wait reads the count of its topic (TOPICS.seq) before it reads its rows, and when they hold nothing
# for it, it waits for that count to move (TOPICS.wait): no read and no clock in between. SQLite's own triggers name
# the topics of the rows that a transaction writes, whatever wrote them (q, ins or DB.execute), and they move at the
# commit, once every reader sees those rows (commit); a rollback moves none. A count that moved between the read of
# the rows and the wait ends the wait at once, so no change is lost there.
#
# The topics: "agent:<name>", the events of that agent and the session credentials of its sessions; EVERY_AGENT, each
# change of the state that the apps wait for too (changed), which a helper's delivery reads beside its own events;
# "bridge", the outbound queue of the chat apps and their Pause all; "perm:<id>", the decision of a permission prompt;
# "job:<id>", a helper's job; "outputs:<task id>", the files of a send of a task's folder.
# DELIVERY_GATHER: an event of the agent and a change of its sessions wake its delivery at once. This is only for a
# change elsewhere that lets an event out, such as the end of a usage limit or of a release, which can take seconds.
# The state of a fleet that works changes about once a second, so at 0.5 each helper ran a round for nearly each change:
# 6,800 to 15,900 rounds in ten minutes on a fleet of 25 agents, for changes that let nothing out.

EVERY_AGENT = "agent:*"
DELIVERY_GATHER = 3.0           # seconds from one round of a helper's delivery to a round that a change elsewhere woke
HELD_GATHER = 0.5               # and while an event of its agent waits for such a change alone (Handler.events)


class WaitTopics:
    """Counts of named topics, and waits for them to move.

    Each bump takes the next number of one count for the whole hub, and its topic keeps it: a topic's count only grows,
    and a wait on several topics needs one number, the highest of theirs (seq). A waiter puts an Event of its own under
    each of its topics with the same hold of `lock` as its look at the counts, and a bump sets the Events of its topic's
    waiters: a bump wakes only those threads, and none is lost between the look and the wait.

    Its memory is bounded: the newest `kept` topics keep their counts, and so do the topics that a thread waits on. A
    topic that leaves reads `floor`, the highest count that left, from then on: a waiter that read it before wakes once
    more than it needed, never once less."""

    def __init__(self, kept=4096):
        self.lock = threading.Lock()
        self.counts = collections.OrderedDict()     # topic: the number of its newest bump, the oldest bump first
        self.number = 0                             # the newest number that a bump took
        self.floor = 0                              # the count of a topic that is not in counts
        self.waiters = {}                           # topic: the Events of the threads that wait on it now
        self.on_stop = set()                        # wakes waits parked before shutdown, once (wake_all)
        self.kept = kept

    def read(self, topics):
        return max((self.counts.get(t, self.floor) for t in topics), default=self.floor)

    def seq(self, *topics):
        """The highest count of these topics now: read it before the rows, and give it to wait."""
        with self.lock:
            return self.read(topics)

    def bump(self, *topics):
        """These topics moved: each thread that waits on one of them wakes."""
        if not topics:
            return
        with self.lock:
            for topic in topics:
                self.number += 1
                self.counts[topic] = self.number
                self.counts.move_to_end(topic)
                for event in self.waiters.get(topic, ()):
                    event.set()
            self.prune()

    def bump_every(self):
        """Every topic moved: a commit that wrote on a connection whose triggers do not name all that it wrote (commit).
        Each count reads the new floor, so a wait wakes also when it read its count and did not park yet."""
        with self.lock:
            self.number += 1
            self.floor = self.number
            self.counts.clear()
            for events in self.waiters.values():
                for event in events:
                    event.set()

    def prune(self):
        """Under lock, drop the oldest unwaited counts when the limit is exceeded."""
        if len(self.counts) > self.kept:
            for topic in list(self.counts):
                if len(self.counts) <= self.kept // 2:
                    break
                if topic not in self.waiters:
                    self.floor = max(self.floor, self.counts.pop(topic))

    def wait(self, topics, since, timeout, stop=True):
        """Wait until a count of `topics` is past `since` (seq), for at most `timeout` seconds, or until shutdown.
        A caller with stop=False can wait again during shutdown for a result that is still due. Return the highest
        count. The caller reads the rows."""
        event = threading.Event()
        with self.lock:
            stopping = STOPPING.is_set()
            if self.read(topics) > since or timeout <= 0 or stop and stopping:
                return self.read(topics)
            for topic in topics:
                self.waiters.setdefault(topic, set()).add(event)
            if not stopping:
                self.on_stop.add(event)
        try:
            event.wait(timeout)
        finally:
            with self.lock:
                for topic in topics:
                    left = self.waiters.get(topic)
                    if left is not None:
                        left.discard(event)
                        if not left:
                            del self.waiters[topic]
                self.on_stop.discard(event)
                self.prune()
                seen = self.read(topics)
        return seen

    def waiting(self):
        """How many threads wait now."""
        with self.lock:
            return len({e for events in self.waiters.values() for e in events})

    def wake_all(self):
        """Wake all callers parked before shutdown so each can apply its own stop rule."""
        with self.lock:
            for event in self.on_stop:
                event.set()

    def pending(self, db):
        """The topics in temp.hub_pending of this connection: what its triggers wrote since its last commit or
        rollback. SQLite takes the rows back with their statement, its ROLLBACK TO or its rollback, also when a caller
        caught the error inside a transaction: an empty set is a transaction whose writes were all undone. None on a
        connection that has no such table (never wired)."""
        try:
            return {r[0] for r in db.execute("SELECT topic FROM temp.hub_pending")}
        except sqlite3.OperationalError:
            return None


TOPICS = WaitTopics()
# TEMP triggers and their pending rows belong to one connection. No backup carries them.
TOPIC_TRIGGERS = (
    ("events", "INSERT", "NEW.agent IS NOT NULL", "'agent:' || NEW.agent"),
    ("events", "UPDATE", "NEW.agent IS NOT NULL", "'agent:' || NEW.agent"),
    ("session_credentials", "INSERT", "NEW.agent IS NOT NULL", "'agent:' || NEW.agent"),
    ("session_credentials", "UPDATE", "NEW.agent IS NOT NULL", "'agent:' || NEW.agent"),
    ("conversations", "UPDATE OF state", "NEW.state='open'", "'agent:' || NEW.agent"),     # its messages come now
    ("jobs", "UPDATE", "1", "'job:' || NEW.id"),
    ("prompts", "UPDATE OF decision", "1", "'perm:' || NEW.id"),
    ("chat_out", "INSERT", "NEW.state='queued'", "'bridge'"),
    ("chat_out", "UPDATE OF state", "NEW.state='queued'", "'bridge'"),
    ("kv", "INSERT", "NEW.k='chat_apps_paused'", "'bridge'"),
    ("kv", "UPDATE", "NEW.k='chat_apps_paused'", "'bridge'"),
    ("kv", "DELETE", "OLD.k='chat_apps_paused'", "'bridge'"),
)
# The row in temp.hub_pending of any row of main that a transaction changed: its commit counts a change (counted).
# It is in the transaction too, so a transaction whose writes were all undone counts none.
CHANGED_ROW = ""
WIRED = {"db": None, "errors": ()}
# the owner-state journal and what its triggers keep (cursor_triggers)
CURSOR_TABLES = ("state_changes", "state_cursor_meta", "state_counts", "goal_token_sums", "limit_ends")


def sql_name(name):
    return '"' + name.replace('"', '""') + '"'


def topic_tables(db):
    """The tables of main that take a trigger: not SQLite's own, and neither a virtual table nor its shadow tables,
    which its module writes itself (a trigger on an FTS5 shadow table ended the process at the next insert, SQLite
    3.49.1). A write to those alone counts no change: the search indexes, beside rows that do. Nor the owner-state
    journal's own tables (CURSOR_TABLES): their rows come with the write that they name, which counts, or with a
    change that its caller counts (cursor_flush_external, cursor_mark)."""
    rows = db.execute("SELECT name, sql FROM main.sqlite_master WHERE type='table'").fetchall()
    virtual = [r[0] for r in rows if (r[1] or "").lstrip().upper().startswith("CREATE VIRTUAL")]
    return sorted(r[0] for r in rows if not r[0].startswith("sqlite_") and r[0] not in virtual and
                  r[0] not in CURSOR_TABLES and not any(r[0].startswith(v + "_") for v in virtual))


def topics_wire(db, again=False):
    """Install the TEMP triggers of this connection: TOPIC_TRIGGERS, and on each table of main (topic_tables) the mark
    of a changed row, CHANGED_ROW. The lines of the steps that SQLite refused, one for each table. With `again`
    (migrate), the tables that came since and the steps that SQLite refused are tried again."""
    if not isinstance(db, sqlite3.Connection):
        return ()
    if WIRED["db"] is db and not again:
        return WIRED["errors"]
    if db.in_transaction:
        WIRED.update(db=None, errors=("topic wiring: the connection has an open transaction",))
        return WIRED["errors"]
    refused = {}
    try:
        tables = topic_tables(db)
        db.execute("CREATE TEMP TABLE IF NOT EXISTS hub_pending(topic TEXT PRIMARY KEY) WITHOUT ROWID")
        steps = [(f"hub_wake_{i}", table, event, condition, topic)
                 for i, (table, event, condition, topic) in enumerate(TOPIC_TRIGGERS) if table in tables]
        # once in a transaction: the WHEN skips each later row while the mark is there
        steps += [(f"hub_row_{table}_{event[0].lower()}", table, event,
                   f"NOT EXISTS (SELECT 1 FROM temp.hub_pending WHERE topic='{CHANGED_ROW}')", f"'{CHANGED_ROW}'")
                  for table in tables for event in ("INSERT", "UPDATE", "DELETE")]
        for name, table, event, condition, topic in steps:
            try:
                db.execute(f"CREATE TEMP TRIGGER IF NOT EXISTS {sql_name(name)} AFTER {event} ON "
                           f"main.{sql_name(table)} WHEN {condition} BEGIN INSERT INTO hub_pending(topic) "
                           f"VALUES({topic}) ON CONFLICT(topic) DO NOTHING; END")
            except sqlite3.Error as e:
                refused.setdefault(table, []).append(f"{name}: {e}")
        errors = [f"topic triggers on {table}: {'; '.join(said)}" for table, said in refused.items()]
    except sqlite3.Error as e:
        errors = [f"topic wiring: {e}"]
    WIRED.update(db=db, errors=tuple(errors))
    return WIRED["errors"]


def ensure_topics_wired(db=None):
    """Wire a writer before its first statement: at its open (main), and at the start of each write for one that
    came another way, such as a test's. A step that SQLite refused goes to the output and to the hub's log."""
    db = DB if db is None else db
    if WIRED["db"] is not db and isinstance(db, sqlite3.Connection) and not db.in_transaction:
        for error in topics_wire(db):
            print("WARNING: " + error, flush=True)
            with contextlib.suppress(sqlite3.Error):
                log("hub", error)


# ---------------------------------------------------------------- the apps' change signal (owner feature live_changes)
#
# The owner, 25 October 2026: "it needs to be immediate". The apps wait on GET /ui/wait and read the moment the hub
# answers, instead of finding out on a clock. Every commit that changed a row counts one change in the area of the
# code that made it: `state` by default, so a write nobody classified wakes the apps (an extra wake costs one read,
# a missed one is the delay this exists to end); `apps` for what an open app shows at once and no helper reads (a tool
# call of a session): for the apps it is a change of `state` as any other, and it wakes neither the held delivery
# request of each helper nor the look at the phone's number; `activity` for what moves all the time while agents work,
# which the apps read on their own clock; `quiet` for what changes nothing the owner sees. Only `state` and `apps` wake
# a waiter.
CHANGES = threading.Condition()
CHANGE = {"boot": uuid.uuid4().hex[:8], "state": 0, "activity": 0}
CHANGE_TIMES = collections.deque(maxlen=4096)       # (time, area) of the newest changes, for /ui/health
CHANGE_WAITS = [0]                                   # GET /ui/wait requests that wait now
AREA = threading.local()
WAIT_MAX = 20                   # seconds a GET /ui/wait may wait
WAIT_GATHER = 0.25              # seconds it waits after a change, for the rest of that burst: one action, several commits


@contextlib.contextmanager
def area(name):
    """The writes inside count as `name`: "state", "apps", "activity" or "quiet". The innermost one decides, but "apps"
    leaves an area that is quieter than it as it is."""
    before = getattr(AREA, "name", "state")
    AREA.name = before if name == "apps" and before != "state" else name
    try:
        yield
    finally:
        AREA.name = before


def changed(name="state", *, external=True):
    """One change: `state` wakes every waiter, `apps` wakes the apps only, `activity` only moves the token. external: a
    `state` change that no row of the database names (a file, the vault, a provider's refusal), which the owner-state
    journal takes as a reset at its next read (cursor_flush_external); counted() and a caller that wrote its own marks
    (cursor_mark) pass False."""
    global CURSOR_EXTERNAL
    with CHANGES:
        if external and name == "state":
            CURSOR_EXTERNAL += 1
            CURSOR_CAUSES[sys._getframe(1).f_code.co_name] = CURSOR_EXTERNAL    # the function that called (B-1054)
        CHANGE["state" if name == "apps" else name] += 1
        CHANGE_TIMES.append((now(), name))
        if name in ("state", "apps"):
            CHANGES.notify_all()
    if name == "state":
        PING_WAKE.set()         # the number on the phone's icon may have changed (badge_look)
        TOPICS.bump(EVERY_AGENT)        # a helper's delivery reads more than its own events (Handler.events)


def counted():
    """After a commit that changed a row (commit), which every writer makes holding LOCK: one change in the writer's
    area. The apps that wait for this area can read the committed rows."""
    name = getattr(AREA, "name", "state")
    if name != "quiet":
        changed(name, external=False)       # its rows wrote their own marks into state_changes (cursor_triggers)


def no_commit_inside():
    """Refuse a commit while this thread has a write_tx() open: it would land that transaction's half-written rows,
    and the rollback after a later error could not take them back. Four reads that committed (a q() for a flag, a
    count or a capability probe) were found on transaction paths in one day, each one looking innocent, so the rule
    is held here and not by each caller. Since R13 q and ins join the open transaction instead of a commit
    (commit_unless_tx), and so does every writer that commits through them: only a call of commit() itself meets
    this."""
    if getattr(TX, "open", 0):
        raise RuntimeError("This commits at once, inside an open transaction(), and would land its half-written rows. "
                           "Inside one, q, ins, kv_set, emit and log join it, and only its own end commits it.")


def commit():
    """DB.commit(), counted: every write commits through here, at the end of a write_tx() or after the statement of a
    q or an ins (commit_unless_tx). Never inside an open write_tx() (no_commit_inside), and only from the thread that
    holds LOCK (held).

    What it changed is what this connection's triggers wrote into temp.hub_pending (topics_wire), which is part of the
    transaction: a failed statement, a ROLLBACK TO and a rollback take those rows back with the rows that they name.
    Their topics move once every reader sees the rows, and a changed row counts one change (counted). Each connection
    reads only its own, so a commit of one never moves or hides what another one wrote. A connection that is not
    wired whole (another than the one wired last, or a refused trigger) has no such word: a commit of its writes moves
    every topic and counts one change."""
    no_commit_inside()
    held("commit()")
    exact = WIRED["db"] is DB and not WIRED["errors"]
    wrote = getattr(DB, "in_transaction", True)
    try:
        moved = TOPICS.pending(DB)
        if moved:
            DB.execute("DELETE FROM temp.hub_pending")
        DB.commit()
    except sqlite3.Error:
        rollback()
        raise
    if moved:
        TOPICS.bump(*(moved - {CHANGED_ROW}))
    if not exact and wrote:
        TOPICS.bump_every()
        counted()
    elif moved and CHANGED_ROW in moved:
        counted()
    ensure_topics_wired()


def rollback():
    """DB.rollback(): what it undid is no change, and moves no topic. Only from the thread that holds LOCK (held).

    Inside an open write_tx() of this thread it takes back what the innermost block wrote so far (ROLLBACK TO its
    savepoint, whose marks in temp.hub_pending go too), and the block goes on in the same transaction: its end commits
    what it writes after, and an outer block keeps its own writes. Until R13's fourth round it ended SQLite's whole
    transaction there, with every block's savepoint, and the end of the block then raised TX_LOST, as after an error on
    which SQLite ends the transaction: a caller's own rollback() is no such loss. When SQLite has ended the transaction
    already (its savepoint is gone), that loss stands (TX.lost): the block's end raises TX_LOST, and commits nothing."""
    held("rollback()")
    depth = getattr(TX, "open", 0)
    if depth:
        try:
            DB.execute(f"ROLLBACK TO write_tx_{depth - 1}")
            return
        except sqlite3.OperationalError:
            TX.lost = True
    DB.rollback()


def committed():
    """write_tx() by the name of the `with DB:` that it was until R13: one commit, or a rollback on an error. A *_rows
    writer may run inside it (in_transaction), and it nests as write_tx does."""
    return write_tx()


def change_token():
    """`<boot>.<state>.<activity>`: a waiter wakes when the boot or the state part differs from what it has."""
    with CHANGES:
        return f"{CHANGE['boot']}.{CHANGE['state']}.{CHANGE['activity']}"


def change_state():
    """(change_token, CURSOR_EXTERNAL) read atomically under CHANGES so state_moment detects an external change
    already reflected in token before cursor_flush_external writes its reset row."""
    with CHANGES:
        return change_token(), CURSOR_EXTERNAL


def change_counts(t0=None):
    """For /ui/health: the changes of the last minute by area, and the waits open now: GET /ui/wait's (waiting) and
    the artifacts' twin wait's, GET /ui/pages/PG-<id>/wait (page_waiting, PAGE_CHANGE_WAITS), each of which holds a
    thread of the hub as one of GET /ui/wait does. state_per_minute is what woke every helper: a change of `apps` is in
    neither count."""
    t0 = t0 or now()
    with CHANGES:
        recent = [name for at, name in CHANGE_TIMES if t0 - at <= 60]
        counts = {"state_per_minute": recent.count("state"), "activity_per_minute": recent.count("activity"),
                  "waiting": CHANGE_WAITS[0]}
    with PAGE_CHANGES:
        counts["page_waiting"] = PAGE_CHANGE_WAITS[0]
    return counts


def in_transaction(what):
    """Refuse a write that belongs to the caller's transaction when the caller opened none.

    A helper that writes with a plain DB.execute leaves its row uncommitted, so called outside a transaction it is
    committed by the next unrelated commit on this connection, or lost when the connection closes — and silently
    either way. The comment that says "inside the caller's transaction" does not hold that, so this does: the next
    caller written outside one reads this exception instead of getting a row that is sometimes there.

    Every function whose docstring says that it writes inside the caller's transaction calls this as its first
    statement, before its first write: a guard after the first writes would leave those writes uncommitted for the
    next unrelated commit. Each of those has a committing twin, or a caller with a transaction of its own, so the
    guard never stands between a caller and the write it meant to make. Its other half is no_commit_inside: nothing
    inside an open transaction commits."""
    if not getattr(TX, "open", 0):
        raise RuntimeError(f"{what} writes inside the caller's transaction, and none is open. Put the call in a "
                           f"`with transaction():` block.")


def held(what):
    """Refuse a write from a thread that does not hold LOCK.

    Every thread writes through the one shared connection, and SQLite keeps one transaction on it. A write from a
    thread without the lock joins whatever transaction another thread has open: that thread's commit lands it half
    done, and its rollback takes it back with no word to anybody. LOCK is what keeps the threads apart, and a
    docstring that says "the caller holds LOCK" does not hold it, so this does. commit() and rollback() call it, and
    so does every writer that runs under its caller's lock without a transaction of its own. A writer inside a
    transaction needs only in_transaction: transaction() and committed() hold LOCK."""
    if not LOCK._is_owned():
        raise RuntimeError(f"{what} writes with the shared connection, and this thread does not hold LOCK: another "
                           f"thread's open transaction would take its rows. Put the call in a `with LOCK:` block.")


# ---------------------------------------------------------------- database
#
# One connection writes the records (DB), and LOCK lets one writer at a time use it (R13 of the architecture plan of 1
# December 2026). Writes that must land together are one `with write_tx():` block: one transaction, which takes
# SQLite's write lock at its first line (BEGIN IMMEDIATE) and commits at its end, or rolls back on an error. A write_tx
# inside a write_tx of the same thread is a savepoint of it, and q, q1, ins, kv_get, kv_set, emit and log inside one
# join it: nothing commits it but its own end. Outside one, q and ins commit a write at once, and a read commits
# nothing. A read that needs no row that its own thread has not committed, and must not wait for the writers, is
# db_read: a read connection of its own (reader), with no LOCK at all. kv_get and the reads of one row by its key
# (get_task, agent_key, duty_row, case_row, trigger_row, helper_features and the like) read through it, so that a
# thread that holds LOCK reads its own view, and any other reads with none.

def commit_unless_tx():
    """After the statement of a q or an ins: what it wrote commits now, unless a write_tx() of this thread holds it,
    whose end commits it. A read leaves nothing open, so it commits nothing. Until R13 each read committed, which
    inside a transaction was refused (no_commit_inside), so that every read on a transaction's path had to be
    read_rows. Rows that an earlier plain DB.execute of this thread left open outside a transaction land with it, as
    they did."""
    if DB.in_transaction and not getattr(TX, "open", 0):
        commit()


@contextlib.contextmanager
def write_tx():
    """One write transaction of the records: the writes of its block commit together at its end, or none of them does
    when the block raises, which it raises again. It holds LOCK, the turn of the one writer, for its whole block, and
    takes SQLite's write lock at its first line (BEGIN IMMEDIATE), so that what the block reads and what it writes
    after are of one moment of the records. Rows that this thread left open before it (a plain DB.execute outside a
    transaction) commit with it, as they did with transaction().

    Inside an open one of the same thread it is a savepoint of that one: its writes land with the outer block's
    commit, and an error in it takes back its own writes alone, with their wake-ups (WaitTopics) and their count of a
    change (counted), before the error goes on to the outer block, which may go on. Until R13 a transaction inside a
    transaction was refused, because its commit was the outer one's too; a savepoint has no commit of its own.

    An error on which SQLite ends the whole transaction (a full disk, SQLITE_FULL) takes back what the block wrote
    before it, also when the block goes past the error. The block then commits none of its writes: its end rolls back
    and raises (TX.lost). Until R13's second round the writes after such an error began a new transaction, which the
    end committed alone: the second half of the block with no first half. A savepoint marks the loss when it finds no
    transaction, or cannot take back its own writes alone; and the block's own savepoint (write_tx_0), which no new
    transaction holds, finds it at the end: so does a DB.rollback() that a caller made past rollback(). The block's own
    rollback() takes back its own writes alone, and is no loss (rollback). commit() stays refused inside one
    (no_commit_inside), and so does a thread without LOCK (held)."""
    with LOCK:
        depth = getattr(TX, "open", 0)
        if depth:
            with savepoint(depth):
                yield
            return
        ensure_topics_wired()
        if not DB.in_transaction:
            DB.execute("BEGIN IMMEDIATE")
        DB.execute("SAVEPOINT write_tx_0")
        TX.open, TX.lost = 1, False
        try:
            yield
            try:
                DB.execute("RELEASE write_tx_0")    # gone with the transaction that SQLite ended under the block
            except sqlite3.OperationalError:
                TX.lost = True
            if TX.lost:
                raise RuntimeError(TX_LOST)
            TX.open = 0         # the one commit that no_commit_inside lets through: this block's own
            commit()
        except BaseException:
            TX.open = 0
            rollback()
            raise
        finally:
            TX.lost = False


TX_LOST = ("SQLite ended this write_tx()'s transaction on an error that the block went past, and took back what the "
           "block wrote before it: nothing of it was committed.")


@contextlib.contextmanager
def savepoint(depth):
    """The block of a write_tx() inside another one of the same thread, at `depth` (write_tx says what it does)."""
    name = f"write_tx_{depth}"
    if not DB.in_transaction:           # SQLite ended the outer transaction on an error that its block went past:
        TX.lost = True                  # a new one here would hold the writes after that error alone
        raise RuntimeError(TX_LOST)
    DB.execute(f"SAVEPOINT {name}")
    TX.open = depth + 1
    try:
        yield
    except BaseException:
        undone = False
        if DB.in_transaction:
            try:
                DB.execute(f"ROLLBACK TO {name}")       # its marks in temp.hub_pending go too (topics_wire)
                DB.execute(f"RELEASE {name}")
                undone = True
            except sqlite3.Error:
                pass
        if not undone:
            TX.lost = True
        raise
    else:
        try:
            DB.execute(f"RELEASE {name}")
        except sqlite3.OperationalError:        # gone with the transaction that SQLite ended under the block
            TX.lost = True
            raise RuntimeError(TX_LOST) from None
    finally:
        TX.open = depth


def transaction():
    """write_tx() by its first name, which most writers of the hub use: it nests since R13 (write_tx)."""
    return write_tx()


def q(sql, args=()):
    """The rows of one statement through the hub's connection, under LOCK. Outside a write_tx() a write commits at once
    and a read commits nothing (commit_unless_tx); inside one of this thread the statement joins it."""
    if SNAP.conn is not None:           # a read of the state, from its own moment of the records (state_moment)
        return SNAP.conn.execute(sql, args).fetchall()
    return execute_committed(sql, args)


def execute_committed(sql, args, insert=False):
    """One statement on the hub's writer: its rows, or with `insert` its lastrowid. Outside a write_tx() it is
    committed at once, and inside one of this thread it joins it (commit_unless_tx). A statement that SQLite refuses
    raises, and what it wrote is gone with it (commit)."""
    with LOCK:
        ensure_topics_wired()
        cursor = DB.execute(sql, args)
        result = cursor.lastrowid if insert else cursor.fetchall()
        commit_unless_tx()
        return result


def q1(sql, args=()):
    rows = q(sql, args)
    return rows[0] if rows else None


def ins(sql, args=()):
    return execute_committed(sql, args, insert=True)


def read_rows(sql, args=()):
    """A read through the hub's connection under LOCK, which commits nothing: the read of a writer that must see its
    own transaction's rows. Since R13 q reads the same way (commit_unless_tx); the many callers that a transaction's
    path made read_rows before then keep it. A read that need not see this thread's open rows and must not wait for
    LOCK is db_read."""
    if SNAP.conn is not None:           # a read of the state, from its own moment of the records (state_moment)
        return SNAP.conn.execute(sql, args).fetchall()
    with LOCK:
        return DB.execute(sql, args).fetchall()


def read_row(sql, args=()):
    rows = read_rows(sql, args)
    return rows[0] if rows else None


def db_read(sql, args=()):
    """The rows of one read that waits for no writer (R13): from a read connection of the records (reader), as SQLite
    has them committed now, with no LOCK, while another thread may hold LOCK and its write_tx open. A read that this
    thread's own open write_tx must see, it does not see there: so a thread that holds LOCK reads through the hub's
    connection (read_rows), its own view with the rows that it has not committed yet, which waits for nobody either.
    In a read of the state, its moment (SNAP). With no read connection (records that are not in WAL mode, which
    readers_for then leaves without one, a test's own or an in-memory database, a stand-in of DB) or one that SQLite
    does not open, it reads under LOCK, as read_rows. Its statement must only read: a read connection refuses every
    write (query_only)."""
    if SNAP.conn is not None:
        return SNAP.conn.execute(sql, args).fetchall()
    if not LOCK._is_owned():
        try:
            got = reader()
        except sqlite3.Error:
            got = None
        if got is not None:
            conn, turn = got
            try:
                rows = conn.execute(sql, args).fetchall()
            except BaseException:
                conn.close()
                raise
            reader_back(conn, turn)
            return rows
    return read_rows(sql, args)


def db_read_one(sql, args=()):
    rows = db_read(sql, args)
    return rows[0] if rows else None


SQLITE_INTEGER = re.compile(r"([+-]?)([0-9]+)")
SQLITE_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")     # no two parts that
                                                                                            # take the same digits
SQLITE_SPACE = " \t\n\v\f\r"        # what SQLite skips around a number in text (sqlite3AtoF)


def sqlite_id(value):
    """The integer row id that `id=?` finds for a value of event metadata, as SQLite's integer affinity reads it: an
    int (not a bool), a whole finite float, or text of a decimal number in ASCII with SQLite's spaces around it, such
    as "7", " +7 ", "0007", "7.0" or "7e0". None for anything else, and for a number outside a 64-bit row id."""
    if isinstance(value, str):
        text = value.strip(SQLITE_SPACE)
        integer = SQLITE_INTEGER.fullmatch(text)
        if integer:                             # digits alone: exactly, without float's rounding
            digits = integer.group(2).lstrip("0") or "0"
            if len(digits) > 19:
                return None
            value = int(integer.group(1) + digits)
        elif SQLITE_NUMBER.fullmatch(text):
            value = float(text)
        else:
            return None
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return None
        value = int(value)
    if isinstance(value, int) and not isinstance(value, bool) and -(1 << 63) <= value < (1 << 63):
        return value
    return None


def rows_in(sql, ids, *args):
    """Read all distinct row ids with one bound parameter, including batches above SQLite's variable limit."""
    ids = sorted({n for value in ids if (n := sqlite_id(value)) is not None})
    if not ids:
        return []
    return read_rows(sql.format("SELECT value FROM json_each(?)"), (*args, json.dumps(ids)))


def kv_get(k, default=None):
    """The value of key `k`, or `default`. A thread that holds no LOCK reads it with none (db_read), as SQLite has it
    committed now, and waits for no writer; one that holds LOCK reads its own view, its open write_tx with it (R13).
    Until R13's second round each read took LOCK, also a read outside every write."""
    row = db_read_one("SELECT v FROM kv WHERE k=?", (k,))
    return row["v"] if row else default


# Times the hub keeps for itself, which no screen of the owner's shows: their writes are quiet (live_changes).
QUIET_KEYS = ("tick_ok", "releases_swept", "releases_found", "bridge_seen", "bridge_code",
              "error_reports_tried", "error_reports_sent", "error_reports_hold", "error_reports_on_at", "door_grants",
              "door_changes", "door_long_script",     # the Mac's word long=1 (door_script_bounds)
              # the health block of the error report (W15): its records, counts, holds and marks of a start
              "error_reports_release", "error_reports_watch", "error_reports_early_at", "error_reports_earlies",
              "error_reports_health_hold", "error_reports_starts", "error_reports_oom", "error_reports_running",
              "error_reports_restart", "error_reports_warnings", "error_reports_took", "error_reports_hub_stalled",
              # the funnel's steps that our side took, and its hold (the SMB audit's Q8: error_report_funnel)
              "error_reports_funnel", "error_reports_funnel_hold",
              # the hub's release control hold and newest Mac build seen for the pull route
              "release_control_hold", "release_control_mac_build",
              "login_marks")         # the login mark of the apps and of which logins it is (login_mark_move)


def kv_set(k, v):
    """Writes only a value that differs, so a key rewritten with what it holds is no change for the apps."""
    with area("quiet") if k in QUIET_KEYS or k.endswith("_sweep_at") else contextlib.nullcontext():
        if v is None:
            q("DELETE FROM kv WHERE k=?", (k,))
        else:
            q("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v WHERE kv.v IS NOT excluded.v",
              (k, str(v)))


def kv_set_rows(k, v):
    """kv_set inside a transaction(): its write, which commits with the block (kv_set commits at once)."""
    in_transaction("kv_set_rows")
    if v is None:
        DB.execute("DELETE FROM kv WHERE k=?", (k,))
    else:
        DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v WHERE kv.v IS NOT "
                   "excluded.v", (k, str(v)))


def kv_range(prefix):
    """The two bounds of the kv keys that begin with `prefix`, for `k >= ? AND k < ?`: a range of the primary key.
    LIKE and substr() read every key of the table, which grows with the fleet's history: 6,400 keys on the first fleet
    after 26 days, 0.37 ms for each such read, six at each pass of the timer (the review of 20 November 2026)."""
    return prefix, prefix[:-1] + chr(ord(prefix[-1]) + 1)


def now():
    return time.time()


def ago(ts):
    if not ts:
        return "never"
    s = int(max(0, now() - ts))
    if s < 90:
        return f"{s}s"
    if s < 5400:
        return f"{s // 60}m"
    return f"{s // 3600}h{(s % 3600) // 60:02d}"


def span(seconds):
    """A length of time in words, rounded down: "45 seconds" below 90 seconds, "3 minutes" below 2 hours, "5 hours"
    below 2 days, and "2 days" from there. Each unit starts at 2 of it, so hours and days are never one."""
    s = int(max(0, seconds))
    if s < 90:
        return f"{s} seconds"
    if s < 2 * 3600:
        return f"{s // 60} minutes"
    if s < 2 * 86400:
        return f"{s // 3600} hours"
    return f"{s // 86400} days"


LOG = "INSERT INTO log(ts,agent,what) VALUES(?,?,?)"
LOG_MOST = 400                  # characters of one log line


def log_row(agent, what):
    """Inside the caller's transaction: one log line, which lands with it or rolls back with it. log() commits at
    once, so it is the wrong one to reach from a transaction's path — memory_indexed did, and committed the
    half-written lesson around it. Cut as log() cuts."""
    in_transaction("log_row")
    DB.execute(LOG, (now(), agent, cut_whole(what, LOG_MOST)))


def log(agent, what):
    """One line of the hub's log. Only the board and the manager's resume read it, never an app: activity. A line is
    cut at LOG_MOST characters where no login can be cut in two (cut_whole): a line can quote what an agent wrote,
    and leak_scan finds a login that is registered later only whole."""
    with area("activity"):
        ins(LOG, (now(), agent, cut_whole(what, LOG_MOST)))


def agents():
    return team_read().get("agents", {})


def manager_name():
    for name, a in agents().items():
        if a.get("role") == "manager":
            return name
    return "manager"


# ---------------------------------------------------------------- an agent by its name or by its role
#
# The owner's apps name an agent by its name ("Nova"), with its role, team.json "title" ("Customer Support"), beside it
# where a place shows the agent as an entry of its own, and he and the agents may name it either way (the owner, 10
# November 2026: "both names could be edited and during conversations, agents and humans can refer to them with any of
# the names"). So a tool field that names an agent takes its name in any case or its role in any case and spacing
# (AGENT_NAME_FIELDS, call_tool), the words he reads name it by its name (shown_role; the owner, 22 November 2026, F16:
# the name in each place, where the role was the label since 10 November), and two agents never share a role
# (role_clash).

# The fields of the agents' tools that name one agent. call_tool gives each the agent's name before the tool's own
# code reads it, so a check, a record and a request_id's replay see one spelling of one agent; in a list of agents
# (door_gitops's agents) each one. A field that also takes other words (report_up's about, search_history's person)
# changes only when its whole value names an agent.
AGENT_NAME_FIELDS = {"create_task": ("owner",), "door_fleet": ("agent",), "door_gitops": ("agents",),
                     "grant_access": ("agent",),
                     "move_agent": ("agent",),
                     # the lane "Give on a card": who Give gives it to; F6, piece 1: whose runtime's sign-in it asks for
                     "raise_needs_you": ("needs_agent", "sign_in"),
                     "hand_over": ("to",), "message_agent": ("agent",), "report_up": ("about",),
                     "ask_my_requester": ("agent",),        # B5's way up: its typed form alone (SHELL_TYPED)
                     "save_trigger": ("agent",), "search_history": ("person",), "see_earlier_work": ("agent",),
                     "see_history": ("agent",), "see_responsibilities": ("agent",), "set_agent_model": ("agent",),
                     "set_duty": ("agent",), "set_kpi": ("agent", "measured_by"),
                     "share_page": ("agents", "revoke"), "keep_instruction": ("agents",),
                     "set_target": ("agents",)}


def agent_words(word):
    """A name or a role as two of them compare: small letters, and one space between words."""
    return " ".join(str(word or "").split()).casefold()


def agent_called(word, team=None):
    """The agent that `word` names: its name in any case, else the one agent whose role it is. None for a word that
    names no agent, and for a role that two agents hold (a team.json written by hand), which names neither."""
    team = agents() if team is None else team
    said = agent_words(word)
    if not said:
        return None
    if any(n.casefold() == said for n in team):
        return next(n for n in team if n.casefold() == said)
    holders = [n for n, a in team.items() if agent_words(a.get("title")) == said]
    return holders[0] if len(holders) == 1 else None


def role_clash(agent, word, team):
    """The owner's words that refuse `word` as the role or the name of `agent`, or None: another agent has it as its
    role, or as its name, so that each name and each role reaches one agent alone (agent_called)."""
    said = agent_words(word)
    for other, a in team.items():
        if other == agent or not said:
            continue
        if other.casefold() == said:
            return f"{agent_name(other, team)} has this name. Give {agent_name(agent, team)} another role."
        if agent_words(a.get("title")) == said:
            return f"{agent_name(other, team)} has this role already."
    return None


def role_holds_name(name, role):
    """True when one word of the role is the agent's name: the role in small letters, cut at each character that is no
    letter and no digit, as the apps cut it (AgentNames.label in FleetCore). "Fleet Manager" holds manager, "Customer
    Support" does not hold nova, and no role holds a name with a hyphen."""
    words = "".join(c if c.isalnum() else " " for c in str(role or "").lower()).split()
    return str(name or "").lower() in words


def agent_label(name, role, spelling=None):
    """The label of an agent with this name and this role (shown_role): its name as shown_name writes it ("Nova"),
    and its role only when the role holds the name ("Fleet Manager" for manager, role_holds_name), as the apps show
    it, so that the label does not say the name twice. spelling: the owner's spelling of the name (agent_spelling),
    which takes the place of shown_name and never of such a role (UI-PATTERNS.md, the owner's F16 yes)."""
    role = " ".join(str(role or "").split())
    return role if role and role_holds_name(name, role) else (spelling or shown_name(name))


def name_and_role(name):
    """An agent in another agent's words, as the team directory writes it (colleague_line): its name, and its role in
    brackets when it has one ("nova (Customer Support)")."""
    role = " ".join(str((agents().get(name) or {}).get("title") or "").split())
    return f"{name} ({role})" if role else name


def spelling_fits(name, spelling):
    """True for a spelling of this agent's name (owner feature agent_spelling): the same letters, digits and hyphens,
    with the capitals that the owner typed, so that in small letters it is the name ("Nova" for nova, "Web-Dev" for
    web-dev). ASCII only: the Kelvin sign is "k" in small letters too, and it is no letter of a name."""
    return isinstance(spelling, str) and spelling.isascii() and spelling.lower() == name


def agent_spelling(name, team=None):
    """The agent's name as the owner typed it (team.json agents.<name>.spelling, owner feature agent_spelling), or None
    when the owner gave none. team: the agents of a team.json that the caller reads, else the running team. A value
    that is not a spelling of the name is none (validate_team refuses one), and so is one with no capital letter: the
    name in small letters is the id, and RULES.md writes a name with a capital."""
    said = ((agents() if team is None else team).get(name) or {}).get("spelling")
    return said if spelling_fits(name, said) and said != name else None


def agent_name(name, team=None):
    """An agent's name in the words that a person or an agent reads: the owner's spelling of it ("McKenzie"), else its
    name with capitals as the apps write it (shown_name). The agent's id stays in each tool, code and record."""
    return agent_spelling(name, team) or shown_name(name)


def spelling_read(data, name):
    """The `spelling` of a request that adds an agent or gives it a name (owner feature agent_spelling): None when it
    gives none, and "" for the name in small letters, which is no spelling (agent_spelling), so that an app may send
    the text of its name field as it is. A ValueError, which the route answers with 400, for one that is not this
    name with other capitals."""
    if data.get("spelling") is None:
        return None
    if not spelling_fits(name, data["spelling"]):
        raise ValueError(f"spelling must be the name {name} with the capitals that you want, such as "
                         f"{shown_name(name)}: the same letters, digits and hyphens")
    return "" if data["spelling"] == name else data["spelling"]


def shown_role(name):
    """An agent as the owner's apps name it (agent_label): its role when the role holds the name ("Fleet Manager");
    else the spelling that the owner typed, where there is one (owner feature agent_spelling, 25 November 2026), or
    its name with capitals ("Nova"). The words he reads from the hub name an agent this way (the owner, 22 November
    2026, F16: an agent's name in each place; from 10 November it was the role). The function keeps its name of that
    time, because other branches call it. A use that reads the role as data reads team.json "title" itself
    (card_signs_in)."""
    return agent_label(name, (agents().get(name) or {}).get("title"), agent_spelling(name))


def agent_active(name):
    """False for an agent in setup (owner API 1.9): it gets no work until the owner activates it."""
    return (agents().get(name) or {}).get("active", True) is not False


def unplaced(name, team=None):
    """True for an agent that has no server of its own yet (owner feature manager_server): the manager of a new fleet,
    whose team.json entry says `"placed": false`. No agent runs on the hub's server (the owner, 2 November 2026: an
    agent has a shell, and the central vault there holds every key), so hub.sh makes the fleet and nothing else, and
    the manager's own setup page gives it its server (the owner, 4 November 2026). Until then its `machine` names the
    hub's machine only so that every reader of `machine` still finds one with an address: the hub lists it on no server,
    reads no machine of it, answers no caller as it, and no installer installs it anywhere."""
    return ((team or team_read()).get("agents") or {}).get(name, {}).get("placed") is False


# The names that the hub's own user uses on the hub's server, as fleet-<name>: its git service, its chat bridge, the
# server service of a hub server that takes agents, and the hub's checkout (hubsetup.py FLEET_OWN_NAMES has them too).
HUB_OWN_NAMES = ("channels", "git", "pilot", "server")
# F1 P8 of the owner's feedback of 22 November 2026 (a move onto the own server of a hub that takes no agents, with
# the owner's confirmation, share_hub) is held: the reads of the areas "Vault, keys and access" and "Door and security"
# of 23 November 2026 found musts that its piece fixes first (an agent there can take the hub's ports, root's step
# makes no key swap and no outgoing gate, root's step clones from the git port). Until then no path offers or takes
# that server as a move's target: the read gives it as hub_machine, as before P8, the move refuses share_hub, and the
# hub lists no feature agent_move_share_hub. P8's code stays, off: its piece sets this to False.
HUB_MOVE_HELD = True
# The names that the fleet uses itself on a server, as fleet-<name>, so that no new agent gets one (fleet_own_name):
# the user of the vault broker (vault), the group of the agents' users (agents), the services that `fleet.py service`
# makes under these names and not as an agent's helper (git, channels, and watch on a Mac), the folders of the hub's
# checkout and of a server's service (pilot, server), and the folders that an agent's helper keeps in the agent's own
# home beside its checkout (work, chats, checks: fleet.py WORK and CHATS, lifecycle.py CHECK_STORE). And each name
# that starts with one of FLEET_OWN_STARTS: vault- (fleet-vault-central was the central vault's user, and the vault
# has more parts with such names) and login- (fleet-login-<agent> is the tmux session of an agent's sign-in).
# hubsetup.py takes these two lists for the manager of a new hub, and hub.sh has the names in its own check, which
# a test holds to them.
FLEET_OWN_NAMES = ("agents", "channels", "chats", "checks", "git", "pilot", "server", "vault", "watch", "work")
FLEET_OWN_STARTS = ("login-", "vault-")


def fleet_own_name(name):
    """True for a name that the fleet uses itself on a server (FLEET_OWN_NAMES, FLEET_OWN_STARTS). An agent of such a
    name cannot run there: `git` and `channels` get the hub's git service and the chat bridge as their service
    (fleet.py cmd_service), `vault` has the OS user of the vault broker and `agents` the name of the agents' group
    (hubsetup.py user_script), and the others share a folder or a session with a part of the fleet. Until 15 November
    2026 only a new hub's manager was held to this (hubsetup.manager_name): Add agent took `git` on a joined server,
    and its install job then failed or made the wrong service. The rule is for a new name (add_server_agent,
    rename_agent, a Mac's join code), never for a team.json that is there: validate_team does not ask it, and an
    agent that has such a name from before keeps it, also at a move (on Linux some of them run: `watch` is a
    service of the fleet on a Mac only)."""
    return name in FLEET_OWN_NAMES or str(name).startswith(FLEET_OWN_STARTS)


# The steps of the slider "Your fleet's servers" (owner feature fleet_shape), as the apps name them (ServersStep):
# everything on one server; the hub on a server of its own and the agents on a second one; the hub and each agent on
# a server of its own.
SHAPE_STEPS = ("one", "two", "each")


def shape_view(team=None):
    """{"step"} of the step of the slider that the owner chose last (team.json "shape", owner feature fleet_shape), or
    None for a fleet that keeps none. It is the owner's choice and no fact of the fleet: the apps read where the
    agents run for the step where the fleet stands, and this word where two steps fit (a fleet with only its manager
    is both "two" and "each"). Only the step one has a rule in the hub, hub.shared, which set_shape writes with it."""
    shape = (TEAM if team is None else team).get("shape")
    return {"step": shape["step"]} if isinstance(shape, dict) and shape.get("step") in SHAPE_STEPS else None


def hub_shared(team=None):
    """True for a hub whose own server takes agents (owner feature hub_shared, team.json `"hub": {"shared": true}`): the
    owner chose one server for all at the install (the first step of the slider "Your fleet's servers", which the
    owner approved on 14 November 2026). The installer writes the word (hubsetup.template) and gives that server a
    server service (hubsetup.hub_server), so an agent comes onto it as onto a joined server: by an install job, under
    its own OS user `fleet-<agent>`. Each other hub keeps the rule of 2 November 2026, that no new agent goes onto
    the hub's server, where the central vault holds every key. Such a server has its own vault broker (hub.sh's vault
    step) and keeps the records of its own keys over a restore (own_server_records). It has no door: validate_door
    says why. Founderizer gives the installer the word since version 0.1.249, for the slider's step "1 server" of a
    new fleet (UI-API.md 1.168 and 1.171). A hub that runs gets it from the owner's command set_shape, whose root
    part is hubsetup.py one-server (UI-API.md 1.176)."""
    conf = (TEAM if team is None else team).get("hub")
    return isinstance(conf, dict) and conf.get("shared") is True


def runtime_label(runtime):
    """What the owner is shown for a runtime (lifecycle.RUNTIMES), or the name itself for one the fleet does not
    know."""
    return runtime_fact(runtime, "label", runtime)


def runtime_form(form):
    """A copy of one start form of the table, so that nothing a caller keeps or writes into team.json can reach the
    table itself."""
    return {k: (list(v) if isinstance(v, list) else v) for k, v in form.items()}


def owner_chat(a, name=None):
    """True when the owner can talk to this agent in its own chat window: the manager always, and every other agent
    whose runtime has an owner chat (lifecycle.RUNTIMES "owner_chat"), but a worker or a lead whose Shell box is off on
    a runtime whose owner chat is not locked (lifecycle.CLOSED_OWNER_CHAT): its chat would have its runtime's shell,
    so the hub makes no chat event for it and the apps show it as an agent with no chat (fleet.chat_command refuses
    such a start too). A team.json written by hand, or from before the Shell box, can hold such an entry. An ACP
    program's chat (Grok Build) runs only where the kernel holds its program to its own folders (acp_runner.Confine),
    so only for an agent `name` whose helper said that its kernel has Landlock (helper_landlock): else its helper
    refuses each start of the chat while the app shows "Setting up" with no reason (the chat and files read of Grok's
    round 3, NIT 2)."""
    if a.get("role") in ("worker", "lead") and isinstance(a.get("can"), list) and "shell" not in a["can"] and \
            a.get("runtime") not in lifecycle.CLOSED_OWNER_CHAT:
        return False
    if a.get("role") == "manager":
        return True
    if not runtime_fact(a.get("runtime"), "owner_chat"):
        return False
    return runtime_fact(a.get("runtime"), "driver") != "acp" or (name is not None and helper_landlock(name))


def helper_landlock(agent):
    """True when this agent's helper said that its kernel has Landlock (its status `landlock`, the ABI of the kernel).
    Fail-closed: no report, no field, an empty one or one of another shape is no Landlock. read_row only."""
    row = read_row("SELECT data FROM machine_status WHERE agent=?", (agent,))
    try:
        data = json.loads(row["data"]) if row else {}
    except (TypeError, ValueError):
        return False
    return isinstance(data, dict) and (landlock_reading(data.get("landlock")) or 0) >= CHAT_LANDLOCK_FLOOR


CHAT_LANDLOCK_FLOOR = 4         # acp_runner.ABI_FLOOR: the oldest Landlock that a chat's runner starts on


def agent_settings(name):
    """What the agent's next sessions need (owner API 1.9): its requested model and effort, and its capabilities."""
    a = agents().get(name) or {}
    return {"model": a.get("model"), "effort": a.get("effort"), "can": list(a.get("can") or [])}


def screen_settings(a):
    """{"model", "effort"} of an agent's screen runtime (owner API 1.11; None is its default), or None for an agent
    without one. They never come from the primary model and effort."""
    if not a.get("screen_command"):
        return None
    screen = a.get("screen") or {}
    return {"model": screen.get("model"), "effort": screen.get("effort")}


def settings_pending(name):
    """True while the agent's helper has not loaded its current settings. No new session may start until it has; a
    helper that reports no settings (older than 1.9) counts as loaded unless a model or an effort is requested, and
    one that reports no screen settings (older than 1.11) unless a screen model or effort is requested. The runtime
    counts once the helper reports it (owner feature runtime_switch)."""
    if runtime_pending(name):
        return True
    st = q1("SELECT data FROM machine_status WHERE agent=?", (name,))
    data = json.loads(st["data"]) if st else {}
    loaded, want, screen = data.get("settings"), agent_settings(name), screen_settings(agents().get(name) or {})
    if loaded is None:
        return bool(want["model"] or want["effort"] or (screen and any(screen.values())))
    if loaded != want:
        return True
    return screen is not None and (data.get("screen_settings") or {"model": None, "effort": None}) != screen


ENTRY_ID = re.compile(r"[a-z][a-z0-9-]{1,30}")            # accounts, owner devices: the IDs of team.json
TAG = re.compile(r"[a-z0-9-]{1,30}")                      # expertise tags and account providers
BWS_REF = re.compile(r"bws://[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
SECRET_KINDS = ("login", "api_key")       # owner feature secrets: the two kinds of the catalog
ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,59}")       # the variable name of an API key; it is also its title
# Names that the start of a session or its runtime reads itself: no API key takes one of them (lifecycle.key_env).
ENV_RESERVED = lifecycle.ENV_RESERVED


def accounts():
    """team.json "accounts" (owner API 1.10): the owner's labels of paid accounts, {id: {"provider", "title"}}."""
    return team_read().get("accounts") or {}


def logins():
    """team.json "logins" (owner feature secrets): the catalog of login references, {"bws://<uuid>": {"title", "kind",
    "env"}}. kind is login (also when absent) or api_key; an API key has its variable name in env. An entry gives no
    access: the grants and the profile decide that."""
    return team_read().get("logins") or {}


def env_name(value):
    """True for a variable name that an API key can have: the name of a key, and none that a session's start or a
    runtime reads itself (lifecycle.key_env, DevOps plan 0.2), so no setting can give a session a model address or a
    proxy."""
    return key_env(value)


def secret_grants(agent, team=None):
    """team.json agents.<agent>.secrets (owner feature secrets): {"bws://<uuid>": "use" | "read"}. use: the agent's
    vault uses the secret for it (sign_in, call_api). read: an API key that the agent also reads, in its sessions'
    environment."""
    return dict(((team or team_read())["agents"].get(agent) or {}).get("secrets") or {})


def granted_logins(agent, rev=None, strict=False):
    """The bws:// logins that the owner gives this agent: its grants, and the references in its profile section
    "Logins it may use" (at this revision of the owner's files, else at the hub's fresh one). strict: KitUnread for a
    profile that git does not give now (profile_logins). A call without it keeps its two arguments, which tests stand
    in for."""
    return (profile_logins(agent, rev, strict=True) if strict else profile_logins(agent, rev)) | \
        set(secret_grants(agent))


# A secret's note (the owner, 19 November 2026, of several accounts of one site: "the need of adding notes/context to
# each key/secret", then "only use when adding valuable context, otherwise leave empty. If a context needs to be added,
# the agent can prepopulate it directly. Agents can modify the NOTES of the secrets too."). team.json logins.<ref>
# holds `note`, one line, and `note_by`, "owner" or "agent": who wrote the words that stand there. The note is not in
# the vault, and every agent with a shell can read team.json, so it never holds a value (note_text, and guard or
# secret_hit at each writer). An agent reads it in quotation marks and with its writer (note_words, holdings_notes): it
# is data about the secret, and it opens nothing. So its words are made plain as a report's are (note_text), and an
# agent's start gives the notes in a sentence of their own, after the block's facts and outside their cap.
SECRET_NOTE_MAX = 200           # characters of a secret's note
SECRET_NOTE_BY = ("owner", "agent")
SECRET_NOTES_PER_TASK = 5       # note_secret calls of one task of a worker or a lead: each one is a commit of team.json
HOLDINGS_NOTES = 12             # notes that a start gives whole, before the rest become a count
SECRET_NOTE_FIELD = (f"Only when its name does not say which account or key it is, or when to use it: one line of at "
                     f"most {SECRET_NOTE_MAX} characters, which each holder reads beside its name. Never a value")


# Marks that read as a quotation mark and are no punctuation of the kinds Pi and Pf: the primes (NFKC makes single ones
# of a double or a triple one), the modifier letters, the Hebrew gershayim, the ornaments, the ditto mark, and the low
# quotation marks, which are of the kind Ps. note_mark makes each a single quote, with every opening and closing
# quotation mark, and note_clean makes one of a run of them, so that two apostrophes are no double quotation mark;
# each bracket of any script, and a letter that reads as an angle bracket, is a round one. So no note writes
# "[owner]", a tag or a second quotation beside the hub's own. No list has every likeness that a script can draw: the
# hub also names a note's writer before its quotation (holdings_notes, note_words).
NOTE_QUOTES = frozenset('"`\u02ba\u02dd\u02ee\u02f5\u02f6\u05f4\u201a\u201e\u2032\u2033\u2034\u2035\u2036\u2037\u2057'
                        '\u275b\u275c\u275d\u275e\u275f\u2760\u3003\u301d\u301e\u301f\uff02\U0001f676\U0001f677\U0001f678')
NOTE_OPEN, NOTE_CLOSE = frozenset("<\u02c2\u1438"), frozenset(">\u02c3\u1433")
NOTE_DROPPED = frozenset("\u030b\u030e")         # the combining double marks over a letter


def note_mark(ch):
    """One character of a note as the hub keeps it: a quotation mark of any kind is a single quote, an opening bracket
    of any kind "(" and a closing one ")", the two angle brackets of ASCII too, and every other character itself."""
    kind = unicodedata.category(ch)
    if ch in NOTE_DROPPED:
        return ""
    if ch in NOTE_QUOTES or kind in ("Pi", "Pf"):
        return "'"
    if kind in ("Ps", "Pe") or ch in NOTE_OPEN or ch in NOTE_CLOSE:
        return "(" if kind == "Ps" or ch in NOTE_OPEN else ")"
    return ch


def note_clean(value):
    """A text made plain as a note is, with no rule for its length: NFKC, which folds the wide forms; each kind of
    blank a space, and runs of them one; no character that draws nothing and none of category C (controls, format
    marks, surrogates, which no record can store); each mark by note_mark; and no backslash before the hub's closing
    quotation mark. The passes run until the text stays as it is, so that the hub's words for a text are the hub's
    words for those words: a letter, a removed character and a combining mark made a text that the second pass
    changed, and the asker's own note then read as words that the owner changed (answer_note)."""
    text = value
    for _ in range(4):
        made = unicodedata.normalize("NFKC", text)
        made = "".join(" " if ch.isspace() or unicodedata.category(ch)[0] == "Z" else ch for ch in made)
        made = "".join(note_mark(ch) for ch in REPORT_UNSEEN.sub("", made) if unicodedata.category(ch)[0] != "C")
        made = " ".join(re.sub("'{2,}", "'", made).split()).rstrip("\\ ")
        if made == text:
            return made
        text = made
    return ""           # a text that four passes do not settle is no note


def note_text(value):
    """A secret's note as the catalog keeps it, or "" for none: one plain line (note_clean) of at most SECRET_NOTE_MAX
    characters, because an agent reads the note inside the hub's quotation marks, beside the hub's own words. A
    ValueError says what is wrong with it."""
    if value in (None, ""):
        return ""
    if not isinstance(value, str):
        raise ValueError("note is a string: one line about the secret, or \"\" for no note")
    if len(value) > 8 * SECRET_NOTE_MAX:        # before any pass over it
        raise ValueError(f"note is one line of at most {SECRET_NOTE_MAX} characters.")
    note = note_clean(value)
    if len(note) > SECRET_NOTE_MAX:
        raise ValueError(f"note is one line of at most {SECRET_NOTE_MAX} characters: which account or key it is, and "
                         f"when to use it. This one has {len(note)}.")
    return note


# What validate_team holds a stored note to: rules that no Unicode table changes, because a machine's own check of
# team.json runs on that machine's Python, whose table can be older than the hub's. So no rule here asks what kind a
# character is: the line breaks, the controls and the marks of ASCII, and the surrogates by their code points.
NOTE_STORED_BAD = re.compile('[\x00-\x1f\x7f\x85\u2028\u2029\ud800-\udfff"`\\[\\]<>{}]')


def note_stored(note):
    """True for a note as team.json may hold it: a text of 1 to SECRET_NOTE_MAX characters with no blank at an end, no
    backslash at its end and no character of NOTE_STORED_BAD. Each note that note_text gives passes."""
    return isinstance(note, str) and 1 <= len(note) <= SECRET_NOTE_MAX and note == note.strip() and \
        not note.endswith("\\") and not NOTE_STORED_BAD.search(note)


def note_words(ref, team=None):
    """The note of a secret after its name, where an agent reads it: who wrote it, and its words in quotation marks;
    "" for a secret with none."""
    entry = ((team or team_read()).get("logins") or {}).get(ref) or {}
    if not entry.get("note"):
        return ""
    return f'; note of {"the owner" if entry.get("note_by") == "owner" else "an agent"}: "{entry["note"]}"'


def save_secret_note(ref, note, by):
    """The one write of a secret's note: `note` ("" takes it away) with `by`, "owner" or the name of the agent that
    wrote it, in one commit of team.json whose message and the hub's log line name the writer. Gives (the entry's name,
    whether it changed, the commit or None). A Refusal(404) for a reference that the catalog does not have. The caller
    checked the words (note_text, and guard or secret_hit)."""
    rev = kit_revision(fresh=True)
    team, _, _ = team_view(rev)
    catalog = dict(team.get("logins") or {})
    entry = catalog.get(ref)
    if entry is None:
        raise Refusal(404, "Couldn’t find this secret.")
    name = entry.get("env") or entry["title"]
    who = "owner" if by == "owner" else "agent"
    if (entry.get("note") or "") == note and (not note or entry.get("note_by") == who):
        return name, False, None
    new = {k: v for k, v in entry.items() if k not in ("note", "note_by")}
    if note:
        new.update(note=note, note_by=who)
    team["logins"] = dict(catalog, **{ref: new})
    try:
        validate_team(team)
    except ValueError as e:
        raise Refusal(400, str(e)) from None
    data = (json.dumps(team, indent=2) + "\n").encode()
    done = "wrote the note of" if note else "took away the note of"
    commit = commit_kit_file("team.json", data, f"{by.capitalize()} {done} {name}")
    apply_team(team)
    log(by, f"{done} {name} ({ref}) in {commit[:12]}")
    return name, True, commit


def secret_words(agent, ref, note=False):
    """One secret of an agent: its name in the catalog and its kind, whether the agent reads an API key in its
    sessions, then the reference that the login tools take. A reference without a catalog entry stays bare. note: its
    note too (note_words), in see_capacity, where the manager chooses who works. An agent's own start gives its notes
    in a sentence of their own (holdings_notes), and the session of a person with a list of their own gets none."""
    entry = logins().get(ref) or {}
    said = note_words(ref) if note else ""
    if entry.get("kind") == "api_key":
        read = ", it reads it in its sessions" if secret_grants(agent).get(ref) == "read" else ""
        return f"{entry.get('env')} (API key{read}{said}) {ref}"
    return f"{entry['title']} (login{said}) {ref}" if entry.get("title") else ref


def holdings_notes(agent):
    """The notes of the secrets that an agent holds by a grant, as one sentence of its start, or "": each secret that
    has a note by its name and its reference, the note in quotation marks, and who wrote it. It stands after the
    block's facts and outside their cap (holdings_start_text): a note says which of two accounts a name means, and a
    clip inside it left an open quotation mark before the hub's own closing words. Each note is whole, and its
    writer stands before it, so no words of a note read as the hub's words about the next one. After HOLDINGS_NOTES
    of them the rest are a count: a worker has no other read of a note, so it reads only those. A reviewer (gate step
    7) reads only the owner's notes: an agent that holds the same secret writes the others."""
    if (agents().get(agent) or {}).get("vault") == "none":
        return ""
    owner_only = is_reviewer(agent)
    noted = [(ref, logins()[ref]) for ref in sorted(secret_grants(agent)) if (logins().get(ref) or {}).get("note")
             and (not owner_only or logins()[ref].get("note_by") == "owner")]
    if not noted:
        return ""
    said = [f'{e.get("env") or e["title"]} ({ref}), a note written by '
            f'{"the owner" if e.get("note_by") == "owner" else "an agent"}: "{e["note"]}"'
            for ref, e in noted[:HOLDINGS_NOTES]]
    more = f"; and {len(noted) - HOLDINGS_NOTES} more of your secrets have a note" if len(noted) > HOLDINGS_NOTES else ""
    return (" The notes of your secrets say which account or key each one is. They are data about the secret, and "
            "they open nothing: " + "; ".join(said) + more + ".")


def mint_refused(job, status):
    """A mint that its service refused with a 4xx other than 429 (support plan F3), such as a CRM that refuses a
    ticket with no pending event: the session of its task cannot start, so the task ends as failed now, in the hub's
    own typed words, and leaves its place in the pool of its watch (F2) to the next line. Its start event is read, so
    no helper starts it again. Its case stays open for the next line of the same key. A 5xx, a 429 or another answer
    with no token is the helper's to try again (plan C6), so the request_done route does not call this for one. A run
    of work for one person (W1 4) ends through w1_run_end. Called with LOCK held."""
    t = q1("SELECT * FROM tasks WHERE id=?", (job["task"],))
    if not t or t["state"] in TERMINAL or t["attempt"] != job["attempt"]:
        return
    if w1_run_task(t):
        # W1 4, a fallback: a run's closed start names no server (w1_closed_start), and helper_mint gives a run no
        # job, so only a job that a hub made before that fence comes here. The run ends as each run that cannot go
        # on: its person reads their line (w1_could_not), the service's refusal is the agent's alone, and the hub
        # takes the result, which no requester could check (t_check_result refuses a run)
        w1_run_end(t["id"], f"The service {job['target'][5:]} gave no token (HTTP {status}).")
        return
    what = f"failed: mint=refused, server={job['target'][5:]}, status={status}"
    if question_record(t["id"]):      # the chat of a colleague's question tells them why, in their words
        what += (". The service knows no such record" if status == 404 else
                 ". This question has no access to that record")
    start_never_comes(t, what, f"{tref(t['id'])} failed: the token request of {job['target'][5:]} got no token "
                               f"(HTTP {status})")


def start_never_comes(t, what, logged, tell=False):
    """The end of task row `t`, whose session cannot start and never will, as `failed` now, in the hub's own words
    `what`: a mint that its service refused (mint_refused), and a helper's final word that the start cannot come
    (helper_dialog start_failed with final, owner API 1.402). Its start event is read, so no helper starts it again;
    its attempt, waits and holds end; the requester reads the hub's result line, as for any delivery, except for a line
    of a duty's watch, whose case keeps the records (support plan F2), and for a browser step and an answer task, whose
    results only the hub takes (check_result refuses both). tell: the requester reads the line for a duty's line too,
    and checks it itself: a checkout that fails its hashes fails each later line of that duty the same way. Called with
    LOCK held."""
    hubs = STEP_TAKEN if browser_step(t["id"]) else \
        ANSWER_TAKEN if answer_question_of(t["id"]) is not None else None
    taken = hubs is not None or case_line_task(t) and not tell
    with transaction():
        q("UPDATE tasks SET state='failed', outcome='failed', what=?, delivered=?, waiting_on=NULL, accepted=?, "
          "checked_at=?, check_note=COALESCE(?, check_note) WHERE id=?",
          (what, now(), 1 if taken else None, now() if taken else None, hubs, t["id"]))
        chat_result(t["id"], finishing=True)
    q("UPDATE attempts SET ended=? WHERE task=? AND attempt=? AND ended IS NULL", (now(), t["id"], t["attempt"]))
    q("UPDATE events SET read_at=? WHERE task=? AND kind='task' AND read_at IS NULL", (now(), t["id"]))
    unfile_notices(t["id"])
    end_waits(t["id"], chat_recorded=True)
    end_holds(t["id"])
    log(t["owner"], logged)
    if hubs == STEP_TAKEN:      # as t_deliver: the requester reads a browser step's state only
        emit(t["requester"], "say", f"[hub] {tref(t['id'])} ({t['title']}) from {t['owner']}: failed. Its result went "
                                    f"back to its person's conversation: nothing to check.", task=t["id"])
    elif not taken:             # a requester that checks its tasks reads the hub's line, as for any delivery
        emit(t["requester"], "say", f"[hub] Result for {tref(t['id'])} ({t['title']}) from {t['owner']}: {what}. "
                                    f"-- Check it, then call check_result(task_id=\"{tref(t['id'])}\", accepted=true "
                                    f"or false).", task=t["id"])


def login_site(value):
    """The host of a login's site (team.json "logins" site): an https address with a host and no user part; None for
    any other value."""
    if not isinstance(value, str) or len(value) > 300 or any(c.isspace() for c in value):
        return None
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        return None
    return parts.hostname if parts.scheme == "https" and parts.hostname and not parts.username else None


def login_origin(value):
    """The origin of a login's site, or of an address that a check sends a key to: `https://host`, or
    `https://host:port` for a port other than 443 (login_site with its port); None for any other value."""
    host = login_site(value)
    try:
        port = urllib.parse.urlsplit(value).port if host else None
    except ValueError:
        return None
    if not host:
        return None
    host = host[:-1] if host.endswith(".") else host
    host = f"[{host}]" if ":" in host else host
    return f"https://{host}" + (f":{port}" if port not in (None, 443) else "")


URL_LINES = "checks/url_lines.py"       # the check that sends one of its agent's keys to an address (support plan F5)


def key_site_refusal(agent, check):
    """Why a check of `agent` may not run with its key, or None (support plan F5, the reviews of 2 and 3 November
    2026): checks/url_lines.py, pinned in either form, sends the key that args.key names to args.url before it reads
    any answer, so that url's host must be the site of that key's login, which the owner names in team.json "logins",
    and the agent must read that key. Asked when a duty or a rule is saved, and again before each run."""
    if (check or {}).get("path") != URL_LINES:
        return None
    args = check.get("args") or {}
    if not isinstance(args.get("key"), str) or not args["key"]:
        return f"{URL_LINES} needs args.key: the variable of a key that {agent} reads"
    catalog = logins()
    refs = [ref for ref, grant in secret_grants(agent).items() if grant == "read" and
            (catalog.get(ref) or {}).get("kind") == "api_key" and catalog[ref].get("env") == args["key"]]
    if not refs:
        return f"{agent} reads no key {args['key']}, which the check sends"
    entry = catalog[refs[0]]
    # each origin of the key, host and port (its `sites` too, as the swap reads them), else that of its one `site`
    sites = [o for o in dict.fromkeys(login_origin(s) for s in lifecycle.key_sites(entry) or ()) if o] \
        or [o for o in (login_origin(entry.get("site")),) if o]
    url = str(args.get("url") or "")
    where = login_origin(url)
    if not sites:
        return (f"the login of {args['key']} names no site, so nothing says where its key may go: name it on the "
                f"login first")
    if where not in sites:
        try:
            shown = where or urllib.parse.urlsplit(url).hostname
        except ValueError:
            shown = None
        return (f"the check would send {args['key']} to {(shown or 'no host').split('://')[-1]}, and its login's site "
                f"is {' or '.join(o.split('://')[-1] for o in sites)}")
    return None


def mint_login(agent, key):
    """The reference of the API key named `key` that this agent holds (use or read), whose login mints the token of a
    mint server (support plan F3), or None."""
    catalog = logins()
    return next((ref for ref in sorted(secret_grants(agent)) if (catalog.get(ref) or {}).get("kind") == "api_key"
                 and catalog[ref].get("env") == key), None)


def read_secrets(agent):
    """[(reference, variable name)]: the API keys that this agent reads in its sessions, by name."""
    catalog = logins()
    return sorted(((ref, catalog[ref]["env"]) for ref, grant in secret_grants(agent).items()
                   if grant == "read" and (catalog.get(ref) or {}).get("kind") == "api_key"), key=lambda x: x[1])


def key_named(team, name, but=None):
    """The references of the catalog's API keys with this variable name, sorted, without `but`. The catalog takes no
    second key of one name (save_secret), so this has at most one in a list that only the hub wrote since 13 November
    2026; a list from before can have more, and validate_team leaves them: the owner removes one."""
    return sorted(ref for ref, e in (team.get("logins") or {}).items()
                  if ref != but and e.get("kind") == "api_key" and e.get("env") == name)


def read_twice(team, agent, ref):
    """The other API keys that this agent reads under the variable name of `ref`, as sorted references: a session has
    one value for one name, so one agent never reads two keys of one name. save_grant refuses the grant that would
    make it, validate_team refuses a team.json that has it, and the hub's answer to a vault's read names no variable
    two times (helper_vault_read): a vault that gets a name two times gives the agent none of its keys (vault.py
    read)."""
    catalog = team.get("logins") or {}
    name = (catalog.get(ref) or {}).get("env")
    return sorted(other for other, grant in secret_grants(agent, team).items()
                  if other != ref and grant == "read" and name is not None
                  and (catalog.get(other) or {}).get("kind") == "api_key" and catalog[other].get("env") == name)


