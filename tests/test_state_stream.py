"""Owner-state cursor sync. All HTTP connections use the fixture hub on loopback."""
import collections
import contextlib
import copy
import hashlib
import http.client
import io
import itertools
import json
import os
import random
import re
import sqlite3
import threading
import time
import unittest
from unittest.mock import patch

import hub
import query_plans
from test_ui_api import OwnerAPI, quick


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(cls(name) for cls in (CursorReads, FullCopies, LoginMark, Scale) for name in
                              cls.__dict__ if name.startswith('test_'))


class CursorFixture(OwnerAPI):
    def state(self, suffix=''):
        code, result = self.request('/ui/state' + suffix)
        self.assertEqual(code, 200, result)
        self.assertIsInstance(result.get('seq'), int, 'an owner snapshot or delta needs a durable cursor')
        return result

    def insert_task(self):
        return hub.ins("INSERT INTO tasks(title,owner,requester,state,created) VALUES('Check','manager','owner',"
                       "'working',1)")

    def insert_message(self):
        with hub.transaction():
            event = hub.DB.execute("INSERT INTO events(agent,kind,text,created,extra) "
                                   "VALUES('manager','say','Ready to check',123456,'{}')").lastrowid
            hub.DB.execute("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
                           "VALUES('new-message','message','Ready to check',?,123456,'mac-app','manager')", (event,))
        return event

    @contextlib.contextmanager
    def stream(self, seq, generation='test-generation', headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        try:
            connection.request('GET', f'/ui/stream?since={seq}&db={generation}', headers=headers or {})
            with connection.getresponse() as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader('Content-Type').split(';')[0], 'text/event-stream')
                yield response
        finally:
            connection.close()
            self.stop_streams()
            try:
                with self.server.idle:
                    self.assertTrue(self.server.idle.wait_for(lambda: not self.server.busy, 3))
            finally:
                hub.STOPPING.clear()

    @staticmethod
    def stop_streams():
        with hub.CHANGES:
            hub.STOPPING.set()
            hub.CHANGES.notify_all()

    def frame(self, response):
        """One delta frame, ignoring SSE comments and a possible initial empty frame."""
        event, data = None, []
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            line = response.readline()
            self.assertTrue(line, 'stream closed before the delta')
            line = line.rstrip(b'\r\n')
            if line.startswith(b'event:'):
                event = line[6:].strip()
            elif line.startswith(b'data:'):
                data.append(line[5:].strip())
            elif not line and data:
                self.assertEqual(event, b'delta')
                return json.loads(b'\n'.join(data))
        self.fail('stream kept the connection open without sending the delta')


class CursorReads(CursorFixture):
    def test_owner_state_and_cursor_zero_include_the_same_snapshot(self):
        tid = self.insert_task()
        self.insert_message()
        full = self.state()
        initial = self.state('?since=0')
        self.assertEqual(set(full) - set(initial), set())
        for field in ('db', 'seq', 'schema_version', 'tasks', 'messages', 'reports', 'needs', 'agents'):
            self.assertEqual(initial[field], full[field], field)
        self.assertEqual(full['tasks'][0]['id'], tid)
        self.assertEqual(full['messages'][0]['request_id'], 'new-message')
        cursor = self.state(f"?since={initial['seq']}&db={initial['db']}")
        self.assertEqual((cursor['changes'], cursor['tombstones'], cursor['reset']), ([], [], False))
        self.assertEqual((cursor['since'], cursor['seq']), (initial['seq'], initial['seq']))

    def test_a_task_rename_updates_the_title_already_on_a_chat_message(self):
        tid = self.insert_task()
        self.insert_message()
        hub.q("UPDATE ui_requests SET about=? WHERE request_id='new-message'", (json.dumps({'task': tid}),))
        before = self.state()
        self.assertEqual(before['messages'][0]['about']['title'], 'Check')
        hub.q("UPDATE tasks SET title='Release notes' WHERE id=?", (tid,))
        delta = self.state(f"?since={before['seq']}&db={before['db']}")
        messages = delta['messages'] if delta['reset'] else [item['value'] for item in delta['changes']
                                                              if item['kind'] == 'messages']
        self.assertEqual(messages, self.state()['messages'])
        self.assertEqual(messages[0]['about']['title'], 'Release notes')

    def test_needs_discussion_and_agent_status_are_the_same_public_rows_as_the_snapshot(self):
        need = self.need()
        seq = self.state()['seq']
        with hub.transaction():
            hub.DB.execute("INSERT INTO need_talk(need,ts,who,text) VALUES(?,2,'owner','Check the label')", (need,))
            hub.DB.execute("INSERT INTO agents(name,last_seen,pubkey) VALUES('manager',2,'fixture private column')")
        delta = self.state(f'?since={seq}&db=test-generation')
        self.assertFalse(delta['reset'])
        values = {(item['kind'], item['key']): item['value'] for item in delta['changes']}
        full = self.state()
        self.assertEqual(values['needs', str(need)], full['needs'][0])
        self.assertEqual(values['agents', 'manager'], full['agents'][0])
        self.assertNotIn('pubkey', values['agents', 'manager'])

    def test_mobile_cursor_preserves_the_open_lists_recent_cards_and_chat_preview(self):
        tid = self.insert_task()
        need = self.need()
        mobile = self.request('/ui/mobile')[1]
        at = self.state('?view=mobile&since=0')
        self.assertEqual((at['tasks'], at['needs'], at['seq']), (mobile['tasks'], mobile['needs'], mobile['seq']))
        self.insert_message()
        with hub.transaction():
            hub.DB.execute("UPDATE tasks SET state='completed' WHERE id=?", (tid,))
            hub.DB.execute("UPDATE needs SET answer='Yes',answered=124000 WHERE id=?", (need,))
            # an answer in a chat changes the phone's "Asked by me": its list comes whole, with no snapshot
            hub.DB.execute("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) "
                           "VALUES('Checked','Check',124001,'manager','new-message')")
        change = self.state(f"?view=mobile&db={at['db']}&since={at['seq']}")
        self.assertFalse(change['reset'])
        current = self.request('/ui/mobile')[1]
        self.assertEqual((change['asks'], change['asked']), (current['asks'], current['asked']))
        self.assertEqual(change['mobile_counts'], current['counts'])
        self.assertEqual(change['mobile_agents'], current['agents'])
        for field, page in (('recent_patch', 'recent'), ('answered_patch', 'answered_needs')):
            update = change[field]
            rows = {row['id']: row for row in at[page] + update['rows']}
            self.assertEqual([rows[n] for n in update['order']], current[page])
        self.assertEqual(change['ended_mark'], current['ended_mark'])
        self.assertEqual(change['seq'], current['seq'])
        for kind, key in (('needs', need), ('tasks', tid)):
            self.assertIn({'kind': kind, 'key': str(key)}, change['tombstones'])
        self.assertEqual((current['needs'], current['tasks']), ([], []))

    def test_derived_read_receipt_and_tombstone_match_the_full_owner_state(self):
        tid = self.insert_task()
        event = self.insert_message()
        seq = self.state()['seq']
        with hub.transaction():
            hub.DB.execute('UPDATE events SET read_at=123457 WHERE id=?', (event,))
            hub.DB.execute('DELETE FROM tasks WHERE id=?', (tid,))
        with self.assertRaises(RuntimeError), hub.transaction():
            hub.DB.execute('DELETE FROM ui_requests')
            raise RuntimeError('roll back the delete')
        delta = self.state(f'?since={seq}&db=test-generation')
        values = {(item['kind'], item['key']): item['value'] for item in delta['changes']}
        self.assertEqual(values['messages', 'new-message'], self.state()['messages'][0])
        self.assertEqual(values['messages', 'new-message']['read_at'], 123457)
        self.assertIn({'kind': 'tasks', 'key': str(tid)}, delta['tombstones'])
        self.assertNotIn({'kind': 'messages', 'key': 'new-message'}, delta['tombstones'])

    def test_an_open_need_discussion_does_not_transfer_unrelated_answered_cards_to_a_phone(self):
        need = self.need()
        with hub.transaction():
            hub.DB.executemany("INSERT INTO needs(title,why,todo,raised,by,answer,answered) "
                               "VALUES(?,'For the archive','Review',1,'manager','Approved',2)",
                               [(f'Archived card {i}',) for i in range(hub.MOBILE_ANSWERED)])
        before = self.state('?view=mobile&since=0')
        self.assertEqual(len(before['answered_needs']), hub.MOBILE_ANSWERED)
        hub.q("INSERT INTO need_talk(need,ts,who,text) VALUES(?,3,'owner','Please explain')", (need,))
        delta = self.state(f"?view=mobile&since={before['seq']}&db={before['db']}")
        values = [change['value'] for change in delta['changes'] if change['kind'] == 'needs']
        self.assertEqual(values, self.request('/ui/mobile')[1]['needs'])
        self.assertLess(len(json.dumps(delta, separators=(',', ':')).encode()), 4096)

    def test_a_phones_delta_gives_an_open_cards_decision_version_as_its_full_read(self):
        """phone_answer_receipts: a phone that follows the delta keeps each open card's version as GET /ui/mobile
        gives it, and a change of what the card asks moves it, so a press from before that change is refused. Bug:
        the delta drops the version, and the phone presses with none, or with the version of before."""
        need = self.need()
        before = self.state('?view=mobile&since=0')
        old = next(n['version'] for n in before['needs'] if n['id'] == need)
        with hub.transaction():
            hub.DB.execute("UPDATE needs SET title='Choose another label' WHERE id=?", (need,))
        delta = self.state(f"?view=mobile&since={before['seq']}&db={before['db']}")
        values = [change['value'] for change in delta['changes'] if change['kind'] == 'needs']
        self.assertEqual(values, self.request('/ui/mobile')[1]['needs'])
        self.assertNotEqual(values[0]['version'], old)
        self.assertEqual(values[0]['version'], hub.decision_version(hub.q1('SELECT * FROM needs WHERE id=?', (need,))))

    def test_registering_a_login_replaces_previously_cached_unmasked_text(self):
        from test_state_read import register
        tid = self.insert_task()
        sample = 'Archive-Only-Word!731'
        hub.q('UPDATE tasks SET title=? WHERE id=?', (sample, tid))
        with self.stream(0) as response:
            before = self.frame(response)
            self.assertEqual(before['tasks'][0]['title'], sample)
            register(sample, 'stream-test')
            after = self.frame(response)
            polled = self.state(f"?since={before['seq']}&db={before['db']}")
            for frame in (after, polled):
                self.assertTrue(frame['reset'])
                self.assertNotEqual(frame['mask'], before['mask'], 'a client keeps older blocks under the old mask')
                self.assertEqual(frame['tasks'][0]['title'], hub.MASK)
                self.assertNotIn(sample, json.dumps(frame))
            hub.q('UPDATE tasks SET title=? WHERE id=?', ('changed ' + sample, tid))
            changed = self.frame(response)
            self.assertFalse(changed['reset'])
            self.assertNotIn(sample, json.dumps(changed))
            self.assertIn(hub.MASK, [item['value']['title'] for item in changed['changes']
                                      if item['kind'] == 'tasks'])

    def test_stream_wakes_on_a_commit_sends_keepalives_and_ends_on_stop(self):
        tid = self.insert_task()
        at = self.state()['seq']
        with patch.object(hub, 'STREAM_HEARTBEAT', .05), self.stream(at) as response:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                line = response.readline()
                self.assertTrue(line, 'stream closed without a keepalive')
                if line.rstrip() == b': keepalive':
                    break
            else:
                self.fail('stream omitted its keepalive')
            with patch.object(hub, 'STREAM_HEARTBEAT', 30):
                hub.q("UPDATE tasks SET title='Latest title' WHERE id=?", (tid,))
                frame = self.frame(response)
                self.assertEqual(frame['since'], at)
                self.assertGreater(frame['seq'], at)
                self.assertFalse(frame['reset'])
                self.assertIn('Latest title', [item['value']['title'] for item in frame['changes']
                                               if item['kind'] == 'tasks'])
                hub.q('DELETE FROM tasks WHERE id=?', (tid,))
                removed = self.frame(response)
                self.assertEqual(removed['since'], frame['seq'])
                self.assertIn({'kind': 'tasks', 'key': str(tid)}, removed['tombstones'])
                self.stop_streams()
                self.assertNotIn(b'event: delta', response.read())

    def test_an_expired_cursor_and_a_different_database_reset_both_transports(self):
        tid = self.insert_task()
        first = self.state()['seq']
        for n in range(32):
            hub.q('UPDATE tasks SET title=? WHERE id=?', (f'Change {n}', tid))
        full = self.state()
        oldest, kept = hub.DB.execute('SELECT MIN(seq),count(*) FROM state_changes').fetchone()
        self.assertLessEqual(kept, 8)
        self.assertGreater(oldest, first)
        boundary = self.state(f'?since={oldest}&db=test-generation')
        self.assertFalse(boundary['reset'])
        for seq, generation in ((oldest - 1, 'test-generation'), (full['seq'], 'previous-database'),
                                (full['seq'] + 1, 'test-generation')):
            with self.subTest(since=seq, db=generation):
                state = self.state(f'?since={seq}&db={generation}')
                with self.stream(seq, generation) as response:
                    frame = self.frame(response)
                for reset in (state, frame):
                    self.assertTrue(reset['reset'])
                    for key in ('db', 'seq', 'tasks', 'messages', 'needs', 'agents'):
                        self.assertEqual(reset[key], full[key], key)

    def setUp(self):
        if self._testMethodName == 'test_an_expired_cursor_and_a_different_database_reset_both_transports':
            limit = patch.object(hub, 'STATE_CHANGE_LIMIT', 8, create=True)
            limit.start()
            self.addCleanup(limit.stop)
        super().setUp()

    def test_replacing_the_owner_key_closes_the_open_stream_before_the_next_row(self):
        tid = self.insert_task()
        first = 'key for the stream fixture'
        with patch.dict(hub.CFG, owner_key_dir=self.tmp.name), patch.dict(hub.OWNER_KEY), patch.dict(hub.OWNER_PROOF):
            hub.keep_owner_key(hashlib.sha256(first.encode()).hexdigest())
            with self.stream(0, headers={'Authorization': 'Bearer ' + first}) as response:
                self.assertEqual(self.frame(response)['tasks'][0]['id'], tid)
                hub.keep_owner_key(hashlib.sha256(b'replacement for the stream fixture').hexdigest())
                hub.q("UPDATE tasks SET title='Visible only to the new key' WHERE id=?", (tid,))
                self.assertNotIn(b'event: delta', response.read())

    def test_a_caller_outside_the_owner_address_cannot_open_a_stream_or_read_a_delta(self):
        for path in ('/ui/stream', '/ui/state'):
            code, _ = self.request(path + '?since=1', source='127.0.0.99')
            self.assertIn(code, (401, 403), path)

    def test_a_cursor_above_zero_names_its_database(self):
        """A cursor is a number of one database: without its db, a delta of another database could pass as its own."""
        for path in ('/ui/stream', '/ui/state'):
            self.assertEqual(self.request(path + '?since=1'), (400, {'error': 'db is required with a since above 0'}))

    def test_the_helpers_steady_writes_give_a_small_delta_and_a_check_in_wakes_no_stream(self):
        """A running fleet's routine writes (a usage reading every 30 s, a presence ping, the records of a turn and of
        a tool listing, a duty task's tool call, a check-in, a turn's result) are rows of the owner's views or none:
        never a new snapshot, and a check-in wakes no stream. Only the agents on the turn's account move with it, and
        the tool call moves no message about its task."""
        hub.TEAM['agents'].update(nova={'role': 'worker', 'runtime': 'claude', 'machine': 'hub', 'can': [], 'account': 'a1'},
                                  ivy={'role': 'worker', 'runtime': 'claude', 'machine': 'hub', 'can': [], 'account': 'a1'},
                                  mia={'role': 'worker', 'runtime': 'claude', 'machine': 'hub', 'can': [], 'account': 'a2'})
        with hub.transaction():
            duty = hub.DB.execute("INSERT INTO responsibilities(agent,text,state,revision,created,updated,created_by,"
                                  "request_id) VALUES('nova','Watch the inbox','active',1,1,1,'owner','r1')").lastrowid
            case = hub.DB.execute("INSERT INTO duty_cases(responsibility,key,title,source,state,opened,by) "
                                  "VALUES(?,'k','Inbox','mail','open',1,'nova')", (duty,)).lastrowid
            tid = hub.DB.execute("INSERT INTO tasks(title,owner,requester,state,created,attempt,duty_case) "
                                 "VALUES('Case work','nova','manager','working',1,1,?)", (case,)).lastrowid
            event = hub.DB.execute("INSERT INTO events(agent,kind,text,created,extra) "
                                   "VALUES('nova','say','About the case',1,'{}')").lastrowid
            hub.DB.execute("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient,about) "
                           "VALUES('about-case','message','About the case',?,1,'mac-app','nova',?)",
                           (event, json.dumps({'task': tid})))      # a tool call of its task changes no word of it
        with hub.LOCK:
            hub.activity(tid, 'Bash')       # the case's first step, once
        at = self.state()
        with hub.LOCK:
            with hub.area('activity'):
                hub.q("INSERT INTO agent_usage(name,data) VALUES('nova',?) ON CONFLICT(name) DO UPDATE SET data=excluded.data",
                      (json.dumps({'tokens': None, 'limits': {'collected_at': hub.now(), 'five_hour': 12}}),))
            hub.presence_ping('nova', 'poll', None, hub.now(), hub.now())
            for key in (f'turn_checked:{tid}', 'turn_started:nova', f'listed:nova:T-{tid}', f'deliver_running:{tid}'):
                hub.kv_set(key, str(hub.now()))
            hub.activity(tid, 'Bash')
            hub.touch('nova')
            hub.q("INSERT INTO thread_events(task,attempt,session,seq,type,data,created) "
                  "VALUES(?,1,'s',1,'result','{}',?)", (tid, hub.now()))
        delta = self.state(f"?since={at['seq']}&db={at['db']}&tasks=window&rest=window")
        self.assertFalse(delta['reset'])
        self.assertLess(len(json.dumps(delta, separators=(',', ':')).encode()), 4096)
        self.assertEqual({(item['kind'], item['key']) for item in delta['changes'] if item['kind'] != 'header'},
                         {('tasks', str(tid)), ('agents', 'nova'), ('agents', 'ivy')})
        first_read = threading.Event()
        answer = hub.Handler.cursor_answer

        def first_answer(handler, query):
            try:
                return answer(handler, query)
            finally:
                first_read.set()

        with patch.object(hub, 'STREAM_HEARTBEAT', 30), patch.object(hub.Handler, 'cursor_answer', first_answer), \
                self.stream(delta['seq']) as response:
            # The stream reads the cursor once before the check-in. Else that first read can come after the check-in
            # and hold its rows, and its frame is a race of this test, not a wake (on the test server it lost the race
            # in three runs of four).
            self.assertTrue(first_read.wait(3), 'the stream never read the cursor')
            with hub.LOCK, hub.area('quiet'):
                hub.q("UPDATE agents SET last_seen=last_seen-60 WHERE name='nova'")    # a check-in after a minute
            with hub.LOCK:
                hub.touch('nova')
            time.sleep(4 * hub.WAIT_GATHER)
            hub.q("UPDATE tasks SET title='Inbox checked' WHERE id=?", (tid,))
            frame = self.frame(response)
            titles = [item['value']['title'] for item in frame['changes'] if item['kind'] == 'tasks']
            self.assertIn('Inbox checked', titles, 'a check-in sent a frame of its own')

    def test_a_write_journals_through_its_own_rows_and_not_the_fleets_history(self):
        """The journal's triggers read the rows that a write moves, whatever the history: a task's write reads the
        messages about that task, a message of an ask reads the tasks of that ask, and a session's token reading
        (every 30 seconds) marks only the goals of its own tasks. R24's second read, round 12: a task's id has the type
        INTEGER, which SQLite looks up in no index of values with no type (state_about_id), so each write of a task
        and each message of an ask read every message with an about; and a token reading wrote two rows for each task
        with a goal that its agent ever had, so from 257 of them each reading took more rows than a delta reads
        (CURSOR_BATCH), and every client read a new snapshot."""
        def journal(write, *args):
            """The VM steps of one write with its triggers, and the (kind, key) of each row that it journaled."""
            steps = [0]

            def step():
                steps[0] += 1
                return 0
            seq = hub.DB.execute("SELECT COALESCE(MAX(seq), 0) FROM state_changes").fetchone()[0]
            hub.DB.set_progress_handler(step, 1)
            try:
                hub.q(write, args)
            finally:
                hub.DB.set_progress_handler(None, 1)
            return steps[0], [tuple(r) for r in hub.DB.execute(
                "SELECT entity_kind, entity_key FROM state_changes WHERE seq>? ORDER BY seq", (seq,))]

        def about(first, count):
            with hub.transaction():
                for n in range(first, first + count):
                    hub.DB.execute("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient,"
                                   "about) VALUES(?,'message','About it',?,1,'mac-app','manager',?)",
                                   (f'about-{n}', n, json.dumps({'task': n})))

        def writes(run):
            return {'task': journal("UPDATE tasks SET title=? WHERE id=1", f'Old work {run}'),
                    'ask': journal("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient,"
                                   "asked) VALUES(?,'message','And?',?,1,'mac-app','manager','ask-1')",
                                   f'asked-{run}', 90_000 + run),
                    'tokens': journal("UPDATE session_tokens SET total=total+1 WHERE agent='manager' AND "
                                      "session_id='sid-1'")}

        with hub.transaction():     # 1,010 ended tasks of the manager, each with a goal and an ask of its own
            hub.DB.executemany("INSERT INTO tasks(id,title,owner,requester,state,created,goal_id,ask) "
                               "VALUES(?,'Old work','manager','owner','completed',1,?,?)",
                               ((n, n, f'ask-{n}') for n in range(1, 1011)))
        hub.q("INSERT INTO thread_events(task,attempt,session,seq,type,data,created) VALUES(1,1,'s',1,'session',?,1)",
              (json.dumps({'session_id': 'sid-1'}),))
        hub.q("INSERT INTO session_tokens(agent,session_id,total,reported) VALUES('manager','sid-1',1,1)")
        about(1, 10)
        few = writes(1)
        about(11, 1000)
        many = writes(2)
        for name in ('task', 'ask'):
            self.assertLess(many[name][0] - few[name][0], 500, (name, few[name], many[name]))
        for run in (few, many):
            self.assertEqual(run['tokens'][1], [('goals', '1'), ('goals', '1')])
            self.assertLess(run['tokens'][0], 5_000)

    def test_the_kept_token_sums_hold_ends_and_counts_follow_each_kind_of_write(self):
        """R24 keeps three values that each read of the state read from the whole history before (state_cursor_schema):
        each goal's measured tokens (the Mac app's goal), the newest hold that ended of each agent and route (an agent's
        view and the marks of its tasks) and the counts of all messages and reports (the phone). A trigger that misses a
        kind of write shows a wrong value until a start fills them again: a pair (agent, session) that two session
        records name, counted twice; a task that moves to another goal or agent and leaves its tokens behind; a reading
        that comes before its record; a hold that opens again and stays the newest end; a delete that leaves an end that
        no other hold takes; a pair that joins a goal and leaves its newest report time behind. Random writes of each
        kind that moves them, each checked against the read of the rows. Known limits, which no write of the hub makes
        (goal_token_triggers, limit_end_triggers): no trigger lowers `at`, so it stays as it was when a pair leaves its
        goal (LEAVES: a write of one of them may leave it newer than the read of the rows, never older, and the read's
        `at` then goes into the kept row) or when a reading's `reported` goes back (the hub's is the time of its
        reading, which only grows: so is the time here); and a hold of before the route column takes its route from its
        task, whose delete is left out here."""
        rnd, agents, sessions = random.Random(24), ('nova', 'ivy', 'mia'), [f's{n}' for n in range(8)]
        clock = itertools.count(1)
        LEAVES = {'goal', 'rename tasks', 'rename readings', 'record moves', 'record goes', 'reading goes', 'task goes'}

        def one(sql, args=()):
            rows = [r[0] for r in hub.DB.execute(sql, args)]
            return rnd.choice(rows) if rows else None

        def task():
            return one("SELECT id FROM tasks ORDER BY id")

        def hold(where):
            return one(f"SELECT id FROM agent_limits WHERE {where} ORDER BY id")

        def two():
            return rnd.sample(agents, 2)
        writes = {
            'task': lambda: ("INSERT INTO tasks(title,owner,requester,state,created,goal_id,needs) "
                             "VALUES('Work',?,'owner','working',1,?,?)",
                             (rnd.choice(agents + (None,)), rnd.choice((None, 1, 2, 3)),
                              rnd.choice(('none', 'screen')))),
            'session record': lambda: ("INSERT INTO thread_events(task,attempt,session,seq,type,data,created) "
                                       "SELECT id,1,?,1,?,?,1 FROM tasks WHERE id=?",
                                       (f'run-{rnd.random()}', rnd.choice(('session', 'session', 'tool_call')),
                                        json.dumps({'session_id': rnd.choice(sessions + [None])}), task())),
            'reading': lambda: ("INSERT INTO session_tokens(agent,session_id,total,reported) VALUES(?,?,?,?) "
                                "ON CONFLICT(agent,session_id) DO UPDATE SET total=excluded.total, "
                                "reported=excluded.reported",
                                (rnd.choice(agents), rnd.choice(sessions), rnd.randint(0, 1000), next(clock))),
            'goal': lambda: ("UPDATE tasks SET goal_id=? WHERE id=?", (rnd.choice((None, 1, 2, 3)), task())),
            'rename tasks': lambda: ("UPDATE tasks SET owner=? WHERE owner=?", two()),
            'rename readings': lambda: ("UPDATE OR IGNORE session_tokens SET agent=? WHERE agent=?", two()),
            'record moves': lambda: ("UPDATE thread_events SET data=?, task=? WHERE id=?",
                                     (json.dumps({'session_id': rnd.choice(sessions)}), task(),
                                      one("SELECT id FROM thread_events ORDER BY id"))),
            'record goes': lambda: ("DELETE FROM thread_events WHERE id=?", (one("SELECT id FROM thread_events"),)),
            'reading goes': lambda: ("DELETE FROM session_tokens WHERE rowid=?",
                                     (one("SELECT rowid FROM session_tokens"),)),
            'task goes': lambda: ("DELETE FROM tasks WHERE id=?", (one(
                "SELECT id FROM tasks WHERE id NOT IN (SELECT task FROM agent_limits WHERE route IS NULL AND task IS "
                "NOT NULL)"),)),
            'hold': lambda: ("INSERT INTO agent_limits(agent,since,until,reset_known,task,route) VALUES(?,1,2,1,?,?)",
                             (rnd.choice(agents), task(), rnd.choice((None, 'primary', 'screen')))),
            'ended hold': lambda: ("INSERT INTO agent_limits(agent,since,until,reset_known,route,ended) "
                                   "VALUES(?,1,2,1,?,?)", (rnd.choice(agents), rnd.choice((None, 'primary', 'screen')),
                                                           rnd.randint(2, 99))),
            'hold ends': lambda: ("UPDATE agent_limits SET ended=? WHERE id=?", (rnd.randint(2, 99),
                                                                                 hold('ended IS NULL'))),
            'hold opens': lambda: ("UPDATE agent_limits SET ended=NULL WHERE id=?", (hold('ended IS NOT NULL'),)),
            'rename holds': lambda: ("UPDATE agent_limits SET agent=? WHERE agent=?", two()),
            'route': lambda: ("UPDATE agent_limits SET route=? WHERE id IN (?,?)",
                              (rnd.choice((None, 'primary', 'screen')), hold('1'), hold('1'))),
            'hold goes': lambda: ("DELETE FROM agent_limits WHERE id=?", (hold('1'),)),
            'holds go': lambda: ("DELETE FROM agent_limits WHERE agent=?", (rnd.choice(agents),)),
            'message': lambda: ("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
                                "VALUES(?,'message','Hello',1,1,'mac-app','nova')", (f'm-{rnd.random()}',)),
            'message goes': lambda: ("DELETE FROM ui_requests WHERE rowid=?", (one("SELECT rowid FROM ui_requests"),)),
            'report': lambda: ("INSERT INTO owner_reports(text,about,created,agent) VALUES('Done','Work',1,'nova')", ()),
            'report goes': lambda: ("DELETE FROM owner_reports WHERE id=?", (one("SELECT id FROM owner_reports"),))}
        kinds, seen = sorted(writes), set()
        for n in range(600):
            kind = rnd.choice(kinds + ['task', 'session record', 'reading', 'hold', 'hold ends'])
            hub.q(*writes[kind]())
            for name, (kept, live) in kept_values(hub.DB).items():
                if name == 'goal tokens' and kind in LEAVES:
                    for goal in set(kept) & set(live):
                        self.assertGreaterEqual(kept[goal][2], live[goal][2], f'`at` of goal {goal} after write {n}, '
                                                                              f'{kind}')
                    for goal, (_total, _n, at) in live.items():
                        hub.q("UPDATE goal_token_sums SET at=? WHERE goal=?", (at, goal))
                    kept, live = ({goal: value[:2] for goal, value in each.items()} for each in (kept, live))
                self.assertEqual(kept, live, f'{name} after write {n}, {kind}')
                if kept:
                    seen.add(name)
        self.assertEqual(seen, {'goal tokens', 'limit ends', 'counts'}, 'a value that the writes never moved')
        # Then only writes that join a pair, as the hub writes them, and `at` after each: a session record, often of a
        # new session; the first reading of a pair that a record names, or its next one; a task; a task whose sessions
        # reported takes a goal.
        joins = {
            'task': writes['task'],
            'session record': lambda: ("INSERT INTO thread_events(task,attempt,session,seq,type,data,created) "
                                       "SELECT id,1,?,1,'session',?,1 FROM tasks WHERE id=?",
                                       (f'run-{rnd.random()}', json.dumps({'session_id': rnd.choice(
                                           sessions + [f'new-{next(clock)}'] * 4)}), task())),
            'reading': lambda: ("INSERT INTO session_tokens(agent,session_id,total,reported) SELECT t.owner, "
                                "json_extract(e.data, '$.session_id'), ?, ? FROM thread_events e JOIN tasks t ON "
                                "t.id=e.task WHERE e.id=? AND t.owner IS NOT NULL AND json_extract(e.data, "
                                "'$.session_id') IS NOT NULL ON CONFLICT(agent,session_id) DO UPDATE SET "
                                "total=excluded.total, reported=excluded.reported",
                                (rnd.randint(0, 1000), next(clock),
                                 one("SELECT id FROM thread_events WHERE type='session' ORDER BY id"))),
            'goal': lambda: ("UPDATE tasks SET goal_id=? WHERE id=?", (rnd.choice((1, 2, 3)), one(
                "SELECT t.id FROM tasks t WHERE t.goal_id IS NULL AND EXISTS (SELECT 1 FROM thread_events e JOIN "
                "session_tokens st ON st.agent=t.owner AND st.session_id=json_extract(e.data, '$.session_id') WHERE "
                "e.task=t.id AND e.type='session') ORDER BY t.id")))}
        for n in range(300):
            kind = rnd.choice(sorted(joins))
            hub.q(*joins[kind]())
            for name, (kept, live) in kept_values(hub.DB).items():
                self.assertEqual(kept, live, f'{name} after the joining write {n}, {kind}')

    def test_a_licence_claim_and_its_end_reach_a_cursor_client(self):
        at = self.state()
        hub.q("INSERT INTO entitlement(id,fleet,token,plan,until,verified,stored) VALUES(1,'fleet','token','teams',?,1,?)",
              (hub.now() + 86400, hub.now()))
        claimed = self.state(f"?since={at['seq']}&db={at['db']}")
        self.assertFalse(claimed['reset'])
        heads, full = {item['key']: item['value'] for item in claimed['changes'] if item['kind'] == 'header'}, self.state()
        self.assertEqual((heads['teams'], heads['ui_features']), (full['teams'], full['ui_features']))
        hub.q("UPDATE entitlement SET ended=? WHERE id=1", (hub.now(),))
        ended = self.state(f"?since={claimed['seq']}&db={claimed['db']}")
        self.assertEqual([item['value'] for item in ended['changes'] if item['key'] == 'teams'], [self.state()['teams']])
        hub.q("DELETE FROM entitlement")
        gone = self.state(f"?since={ended['seq']}&db={ended['db']}")
        self.assertIn({'kind': 'header', 'key': 'teams'}, gone['tombstones'])
        self.assertNotIn('teams', self.state())

    def test_an_owner_work_mark_that_no_row_journals_reaches_a_cursor_client(self):
        """R22 with R24: the owner's Mac starts its work with the owner key when a mark of owner_work changes
        (OwnerSigningCoordinator), and with the stream it reads deltas, with a whole read only every ten minutes. A new
        reading of the central vault changes the vault mark and no row (owner_work_vault): the tick's step journals it
        and wakes the waiters, so that the next delta carries the snapshot's owner_work. The phone's shape has none."""
        with patch.dict(hub.OWNER_WORK_SEEN, clear=True):
            with hub.LOCK:
                hub.owner_work_changes()        # the first reading of this start
            at = self.state()
            with hub.LOCK:
                hub.owner_work_changes()
            self.assertEqual(self.state(f"?since={at['seq']}&db={at['db']}")['changes'], [], 'no change, no mark')
            with patch.dict(hub.OWNER_WORK, vault='a-new-vault-mark'):
                before = hub.CHANGE['state']
                with hub.LOCK:
                    hub.owner_work_changes()
                self.assertGreater(hub.CHANGE['state'], before, 'no wake of /ui/wait and of the streams')
                delta = self.state(f"?since={at['seq']}&db={at['db']}")
                self.assertFalse(delta['reset'])
                heads = {item['key']: item['value'] for item in delta['changes'] if item['kind'] == 'header'}
                self.assertEqual(heads.get('owner_work'), self.state()['owner_work'])
                self.assertEqual(heads['owner_work']['vault'], 'a-new-vault-mark')
                phone = self.state(f"?since={at['seq']}&db={at['db']}&view=mobile")
                self.assertNotIn('owner_work', {item['key'] for item in phone['changes'] if item['kind'] == 'header'})

    def test_external_change_between_flush_and_moment_forces_reset_snapshot(self):
        """CEX-27: an external change (changed('state', external=True)) that arrives after cursor_flush_external()
        and before state_moment() must cause cursor_delta() to return None (forcing a reset snapshot) rather than
        returning reset=False with an advanced token and empty changes."""
        at = self.state()
        orig_flush = hub.cursor_flush_external

        def flush_then_external():
            orig_flush()
            hub.changed("state", external=True)

        with patch.object(hub, "cursor_flush_external", flush_then_external):
            delta = hub.cursor_delta({"since": str(at["seq"]), "db": at["db"]})
        self.assertIsNone(delta)
        # And the HTTP route recovers cleanly with a full reset snapshot carrying the flushed reset.
        orig_flush_2 = hub.cursor_flush_external
        fired = [False]

        def flush_once_then_external():
            orig_flush_2()
            if not fired[0]:
                fired[0] = True
                hub.changed("state", external=True)

        at2 = self.state()
        with patch.object(hub, "cursor_flush_external", flush_once_then_external):
            ans = self.state(f"?since={at2['seq']}&db={at2['db']}")
        self.assertTrue(ans["reset"])

    def test_a_fifth_stream_of_one_key_ends_the_oldest(self):
        """Each open stream holds a thread and builds its own snapshots: one owner key keeps STREAMS_PER_KEY."""
        tid, at = self.insert_task(), self.state()['seq']
        opened = []
        try:
            for _ in range(hub.STREAMS_PER_KEY + 1):
                connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
                connection.request('GET', f'/ui/stream?since={at}&db=test-generation')
                opened.append((connection, connection.getresponse()))
                self.assertEqual(opened[-1][1].status, 200)
            self.assertEqual(opened[0][1].readline(), b'', 'the oldest stream stayed open')
            hub.q("UPDATE tasks SET title='Still streamed' WHERE id=?", (tid,))
            for _, response in opened[1:]:
                self.assertIn('Still streamed', json.dumps(self.frame(response)))
        finally:
            for connection, _ in opened:
                connection.close()
            self.stop_streams()
            try:
                with self.server.idle:
                    self.assertTrue(self.server.idle.wait_for(lambda: not self.server.busy, 3))
            finally:
                hub.STOPPING.clear()

    def test_a_stream_takes_a_long_wait_place_whatever_its_wait_says(self):
        """A stream holds its thread until its client or the hub ends it: with each long-wait place taken (R11's
        HubServer.long_slots), one more gets 503 hub_busy at once, also with a wait=0 or a wait that is no number, which
        would otherwise hold a thread outside the bound."""
        slots = threading.BoundedSemaphore(1)
        self.assertTrue(slots.acquire(blocking=False))
        self.server.long_slots, self.server.said_full = slots, lambda line: None
        for wait in ('', '&wait=0', '&wait=never'):
            with self.subTest(wait=wait):
                self.assertEqual(self.request('/ui/stream?since=0' + wait), (503, hub.BUSY_SAID))

    def test_an_open_device_stream_closes_when_the_owner_address_is_removed(self):
        tid = self.insert_task()
        address, token = '127.0.0.5', 'test device stream key'
        hub.TEAM['owner_devices'] = {'tablet': {'address': address, 'label': 'Tablet'}}
        hub.q("INSERT INTO owner_devices(device,sha256,created) VALUES('tablet',?,1)",
              (hashlib.sha256(token.encode()).hexdigest(),))
        headers = {'Authorization': 'Bearer ' + token, 'X-Test-Source': address}
        with self.stream(0, headers=headers) as response:
            self.assertEqual(self.frame(response)['tasks'][0]['id'], tid)
            with patch.dict(hub.TEAM['addresses'], owner=''):
                code, _ = self.request('/ui/state', headers=headers, source=address)
                self.assertEqual(code, 503)
                hub.q("UPDATE tasks SET title='After revocation' WHERE id=?", (tid,))
                self.assertEqual(response.readline(), b'')


# ---- R24's hot reads (the audit of 3 December 2026): what the frames, the timers and the snapshots read at scale

AGENTS = ('manager', 'nova', 'ivy', 'mia')
SCALE_TEAM = {'addresses': {'owner': '127.0.0.1', 'hub': '127.0.0.2'},
              'agents': {name: {'role': 'manager' if name == 'manager' else 'worker', 'runtime': 'claude',
                                'machine': 'hub', 'can': []} for name in AGENTS}}
# The tables that grow with a fleet's history, which no read of a frame, of a pass of the timers or of a part of a
# snapshot reads whole (query_plans), and the partial indexes whose rows stay few however long a fleet runs: the open
# tasks, the usage-limit holds that are open or not resumed yet, the unknown outcomes.
HISTORY = ('tasks', 'attempts', 'events', 'ui_requests', 'owner_reports', 'thread_events', 'session_tokens',
           'outcomes', 'holds', 'agent_limits', 'goals', 'goal_steps', 'spends', 'state_changes')
BOUNDED = {'task_open', 'task_owner_open', 'state_limit_open', 'state_limit_unresumed', 'state_outcome_checker',
           'outcome_unknown', 'event_unread_say', 'event_unread_task'}
TURN = json.dumps({'turns': 2, 'running': True, 'doing': 'Running a command', 'calls': {}})


def fleet_history(db, n, end):
    """A history of n tasks of the four agents, one a minute up to `end`, written with `db` in one transaction. Each
    task has its attempt, an event of its agent and one of the manager that were read, a message, a report, a session
    record and its token reading. The newest 4 work, the 4 before them wait in the queue, the rest are completed. Every
    10th has a hold and an outcome that ended, and one of the open goals 1 to 4 or, every 25th, of the 5 goals that are
    done; every 100th has a usage-limit hold that ended and resumed. The goals are the same 10 at each size, each with
    3 spends and a plan of 10 steps, and the 20 tasks before the queue carry goal 1's steps two by two. Then one open
    hold of nova's, one message that the manager has not read and an unknown send of a working task."""
    start, done = end - 60 * n, 5
    tasks, attempts, events, messages, reports, records, readings, holds, outcomes, limits = ([] for _ in range(10))
    for i in range(1, n + 1):
        at, owner = start + 60 * i, AGENTS[i % 4]
        state = 'working' if i > n - 4 else 'queued' if i > n - 8 else 'completed'
        goal = step = None
        if n - 27 <= i <= n - 8:
            goal, step = 1, 10 + (i - n + 27) // 2
        elif i > n - 8:
            pass
        elif i % 25 == 0:
            goal = 6 + (i // 25) % done
        elif i % 10 == 0:
            goal = (i // 10) % 5            # 1 to 4: a multiple of 50 is a multiple of 25
        tasks.append((i, f'Task {i}', owner, state, at, goal, step))
        attempts.append((i, at, at + 50 if state == 'completed' else None, TURN if state == 'working' else None))
        events += [(2 * i - 1, owner, 'say', i, 'Done', at + 2, at + 3),
                   (2 * i, 'manager', 'say', None, 'Please check', at + 1, at + 2)]
        messages.append((f'm-{i}', 2 * i, at + 1, owner))
        reports.append((i, f'Task {i}', at + 30, owner))
        records.append((i, f's-{i}', json.dumps({'session_id': f's-{i}'}), at + 1))
        readings.append((owner, f's-{i}', 1000 + i, at + 50))
        if i % 10 == 0:
            holds.append((i // 10, i, owner, 'released', at + 5, at + 6))
            outcomes.append((i, i // 10, f'tc-{i}', 'done', at + 6, at + 7))
        if i % 100 == 0:
            limits.append((owner, at, at + 600, i, at + 600, at + 600, 'primary' if i % 200 else 'screen'))
    holds.append((n // 10 + 1, n, AGENTS[n % 4], 'released', end - 50, end - 40))
    outcomes.append((n, n // 10 + 1, 'tc-open', 'unknown', end - 40, None))
    limits.append(('nova', end - 60, end + 3600, None, None, None, 'primary'))
    events.append((2 * n + 1, 'manager', 'say', None, 'Are you there?', end - 100, None))
    x = db.executemany
    x("INSERT INTO tasks(id,title,owner,requester,state,created,attempt,goal_id,step) VALUES(?,?,?,'manager',?,?,1,?,?)",
      tasks)
    x("INSERT INTO attempts(task,attempt,created,ended,turn) VALUES(?,1,?,?,?)", attempts)
    x("INSERT INTO events(id,agent,kind,task,text,created,extra,read_at) VALUES(?,?,?,?,?,?,'{}',?)", events)
    x("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
      "VALUES(?,'message','Please check',?,?,'mac-app',?)", messages)
    x("INSERT INTO owner_reports(id,text,about,created,agent) VALUES(?,'Checked',?,?,?)", reports)
    x("INSERT INTO thread_events(task,attempt,session,seq,type,data,created) VALUES(?,1,?,0,'session',?,?)", records)
    x("INSERT INTO session_tokens(agent,session_id,total,reported) VALUES(?,?,?,?)", readings)
    x("INSERT INTO holds(id,task,kind,by,state,created,attempt,released) VALUES(?,?,'approval',?,?,?,1,?)", holds)
    x("INSERT INTO outcomes(task,attempt,hold,tool_call_id,state,created,resolved,checker) VALUES(?,1,?,?,?,?,?,'hub')",
      outcomes)
    x("INSERT INTO agent_limits(agent,since,until,reset_known,task,ended,resumed,route) VALUES(?,?,?,1,?,?,?,?)", limits)
    no_limits = json.dumps({'money': None, 'tokens': None, 'deadline': None})
    x("INSERT INTO goals(id,title,text,state,revision,limits,created,updated,request_id,next_step,next_step_id) "
      "VALUES(?,?,'Grow',?,1,?,?,?,?,?,?)",
      [(g, f'Goal {g}', 'active' if g <= 5 else 'done', no_limits, start, start, f'goal-{g}',
        'Step 1' if g <= 5 else None, 10 * g if g <= 5 else None) for g in range(1, 6 + done)])
    x("INSERT INTO goal_steps(id,goal,n,text,state,created,updated) VALUES(?,?,?,?,?,?,?)",
      [(10 * g + k, g, k + 1, f'Step {k + 1}', 'todo' if g <= 5 else 'done', start, start)
       for g in range(1, 6 + done) for k in range(10)])
    x("INSERT INTO spends(goal,cents,currency,what,by,created) VALUES(?,100,'EUR','A tool','manager',?)",
      [(g, start) for g in range(1, 6 + done) for _ in range(3)])
    x("INSERT INTO agents(name,last_seen,alive,alive_ts) VALUES(?,?,?,?)",
      [(name, end, name, end) for name in AGENTS])


def kept_values(db):
    """What the triggers keep beside what a read of the whole history gives (state_cursor_schema): {name: (kept,
    live)} for the goals' measured tokens, the newest ended hold of each agent and route, and the counts."""
    def goals(sql):
        return {r['goal']: (r['total'], r['n'], r['at']) for r in db.execute(sql)}
    counts = dict(db.execute("SELECT kind, n FROM state_counts WHERE scope='' AND kind IN ('messages','reports')"))
    return {'goal tokens': (goals("SELECT goal, total, n, at FROM goal_token_sums"), goals(hub.GOAL_TOKENS_LIVE)),
            'limit ends': ({r[0] for r in db.execute("SELECT id FROM limit_ends")},
                           {r[0] for r in db.execute(hub.LIMIT_ENDS_LIVE)}),
            'counts': (counts, {'messages': db.execute("SELECT COUNT(*) FROM ui_requests").fetchone()[0],
                                'reports': db.execute("SELECT COUNT(*) FROM owner_reports").fetchone()[0]})}


def counted(call):
    """(what call() gave, the SQLite steps that it took on hub.DB, each statement that it ran there with its values)."""
    db, steps = hub.DB, [0]
    kept = query_plans.Kept(db)

    def step():
        steps[0] += 1
        return 0
    db.set_progress_handler(step, 1)
    try:
        with patch.object(hub, 'DB', kept), patch.object(hub, 'CURSOR_DB', kept):
            answer = call()
    finally:
        db.set_progress_handler(None, 1)
    return answer, steps[0], kept.ran


class FullCopies(CursorFixture):
    """The hourly count of the full copies (B-1054): one line for each hour, with the copies by their reason and the
    reset rows by their cause. Its rows and names are made up."""
    HOUR = 1_800_000_000        # 2027-01-15 08:00:00 UTC
    SPAN = "Full copies, 2027-01-15 08:00:00 to 2027-01-15 09:00:00 UTC"
    NONE = ("0 sent to apps (reset row 0, more than 512 marks 0, external change 0, cursor too old 0). Reads from 0: 0. "
            "Logins changed: 0. Login mark moved: 0 (can be too high). Reset rows written: 0.")

    def setUp(self):
        super().setUp()
        for name, empty in (("FULL_COPIES", collections.Counter), ("LOGIN_MARK", lambda: [None]),
                            ("CURSOR_CAUSES", dict), ("LOGINS_SEEN", lambda: [hub.secret_key()])):
            new = patch.object(hub, name, empty(), create=True)
            new.start()
            self.addCleanup(new.stop)
        self.tid = self.insert_task()
        hub.q("DELETE FROM state_counts WHERE kind GLOB 'copies*'")     # the fixture's own start
        self.at_time(self.HOUR)
        self.at = self.state()

    def at_time(self, at):
        """The timers' step at this time. A hub without the count has none, and then line() finds no line."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            getattr(hub, "full_copies_line", lambda t0: None)(at)
        return out.getvalue()

    def line(self, at=HOUR + 3600):
        """The line of the hour, which the pass at this time writes: the same one in the log and in the journal."""
        printed = self.at_time(at)
        lines = [row["what"] for row in hub.q("SELECT what FROM log WHERE what GLOB 'Full copies*' ORDER BY id")]
        self.assertEqual(len(lines), 1, "the hour that ended has no line of its full copies")
        self.assertEqual(printed, lines[0] + "\n")
        return lines[0]

    def read(self, since=None, db="test-generation", **query):
        """One read of an app from its cursor: True when it got a full copy."""
        at = self.at["seq"] if since is None else since
        return self.state(f"?since={at}&db={db}" + "".join(f"&{k}={v}" for k, v in query.items()))["reset"]

    def test_a_reset_row_of_a_table_gives_a_copy_to_each_app_and_is_one_row(self):
        hub.kv_set("fleet_id", "made-up-fleet")         # the trigger of a table writes it
        self.assertEqual([self.read(), self.read()], [True, True])
        line = self.line()
        self.assertIn("2 sent to apps (reset row 2, more than 512 marks 0, external change 0, cursor too old 0)", line)
        self.assertIn("Reset rows written: 1 (kv 1).", line)

    def test_a_reset_row_of_the_hubs_code_names_the_functions_that_called(self):
        def team_written():
            hub.changed()
        with patch.dict(hub.MCP, problems={"made-up": "refused", "other": "refused", "third": "refused"}):
            hub.mcp_forget("made-up")
            self.assertTrue(self.read())
            seq = hub.cursor_seq()
            hub.mcp_forget("other")
            hub.mcp_forget("third")
            team_written()
        self.assertTrue(self.read(seq))                 # one row for the three calls, and each name once
        line = self.line()
        self.assertIn("2 sent to apps (reset row 2,", line)
        self.assertIn("Reset rows written: 2 (mcp_forget 1, mcp_forget+team_written 1).", line)

    def test_more_marks_than_one_read_takes_have_a_reason_of_their_own(self):
        hub.cursor_mark([("tasks", self.tid + n) for n in range(hub.CURSOR_BATCH + 1)])
        self.assertTrue(self.read())
        line = self.line()
        self.assertIn("1 sent to apps (reset row 0, more than 512 marks 1,", line)
        self.assertIn("Reset rows written: 0.", line)

    def test_an_external_change_in_the_middle_of_a_read_has_a_reason_of_its_own(self):
        flush = hub.cursor_flush_external

        def then_a_change():
            flush()
            hub.changed()
        with patch.object(hub, "cursor_flush_external", then_a_change):
            self.assertIsNone(hub.cursor_delta({"since": str(self.at["seq"]), "db": self.at["db"]}))
        self.assertIn("1 sent to apps (reset row 0, more than 512 marks 0, external change 1,", self.line())

    def test_a_cursor_that_the_journal_no_longer_holds_has_a_reason_of_its_own(self):
        self.insert_task()
        hub.q("UPDATE state_cursor_meta SET min_kept_seq=?", (hub.cursor_seq(),))
        self.assertTrue(self.read())
        self.assertIn("1 sent to apps (reset row 0, more than 512 marks 0, external change 0, cursor too old 1).",
                      self.line())

    def test_a_cursor_of_another_database_or_ahead_of_the_journal_has_a_reason_of_its_own(self):
        self.assertEqual([self.read(db="previous-database"), self.read(self.at["seq"] + 1), self.read()],
                         [True, True, False])
        self.assertIn("2 sent to apps (reset row 0, more than 512 marks 0, external change 0, cursor too old 0, "
                      "another database 1, cursor ahead of the journal 1).", self.line())

    def test_a_hub_with_no_journal_or_an_empty_one_has_a_reason_of_its_own(self):
        with patch.object(hub, "CURSOR_DB", None):
            self.assertIsNone(hub.cursor_delta({"since": "1", "db": "test-generation"}))
        hub.q("DELETE FROM state_changes")
        self.assertIsNone(hub.cursor_delta({"since": "1", "db": "test-generation"}))
        self.assertIn("2 sent to apps (reset row 0, more than 512 marks 0, external change 0, cursor too old 0, "
                      "no journal 1, empty journal 1).", self.line())

    def test_an_older_task_with_more_rows_than_one_read_takes_has_a_reason_of_its_own(self):
        with hub.transaction():
            hub.DB.executemany("INSERT INTO notes(task,agent,ts,text) VALUES(?,'manager',1,'Made up')",
                               [(self.tid,)] * (hub.CURSOR_BATCH + 1))
        since = hub.cursor_seq()
        hub.cursor_mark([("task_window", self.tid)])
        with patch.dict(hub.OLDER, on=True), patch.object(hub, "older_before", lambda: self.tid + 1):
            self.assertIsNone(hub.cursor_delta({"since": str(since), "db": "test-generation", "tasks": "window"}))
        self.assertIn("cursor too old 0, many rows of older tasks 1).", self.line())

    def test_a_read_from_zero_is_no_copy_of_the_count(self):
        self.assertTrue(self.read(0))
        self.assertEqual(self.line(), f"{self.SPAN}: {self.NONE}".replace("from 0: 0", "from 0: 1"))

    def test_an_hour_with_none_gives_a_line_with_zeros_and_no_app_wakes_for_it(self):
        self.assertFalse(self.read())
        wakes, seq = dict(hub.CHANGE), hub.cursor_seq()
        self.assertEqual(self.at_time(self.HOUR + 3599), "", "the hour has not ended")
        self.assertEqual(self.line(), f"{self.SPAN}: {self.NONE}")
        self.assertEqual((dict(hub.CHANGE), hub.cursor_seq()), (wakes, seq))
        self.assertEqual(self.at_time(self.HOUR + 3605), "", "a second line for one hour")

    def test_the_count_is_in_no_answer_of_the_apps(self):
        self.line()
        hub.kv_set("fleet_id", "made-up-fleet")
        self.assertTrue(self.read(db="previous-database"))
        with hub.LOCK:
            hub.error_reports_stopping()
        self.assertEqual({row["kind"] for row in hub.q("SELECT kind FROM state_counts WHERE kind GLOB 'copies*'")},
                         {"copies", "copies_reset", "copies_since"})
        since = self.state()["seq"]
        self.insert_task()
        phone = self.state("?view=mobile")
        delta = self.state(f"?since={since}&db=test-generation&view=mobile")
        self.assertEqual(delta["mobile_counts"], phone["counts"])
        for answer in (self.state(), phone, delta):
            self.assertNotIn("copies", json.dumps(answer).lower())

    boots = itertools.count()

    def restart(self, planned):
        """The next process of the hub, on the same records."""
        if planned:
            with hub.LOCK:
                hub.error_reports_stopping()
        getattr(hub, "FULL_COPIES", {}).clear()
        hub.LOGINS_SEEN[0] = None
        with patch.dict(hub.CHANGE, boot=f"boot-{next(self.boots)}"):
            hub.state_cursor_schema()

    def test_an_hour_that_a_restart_cut_says_so_and_keeps_the_count_of_a_planned_stop(self):
        self.read(db="previous-database")
        self.restart(planned=True)
        self.assertTrue(self.read())
        self.assertEqual(self.line(), f"{self.SPAN}, cut by 1 start of the hub: 2 sent to apps (reset row 1, more than "
                         "512 marks 0, external change 0, cursor too old 0, another database 1). Reads from 0: 0. "
                         "Logins changed: 0. Login mark moved: 0 (can be too high). Reset rows written: 1 (hub start "
                         "1).")

    def test_an_hour_that_a_crash_cut_says_that_the_copies_before_it_are_not_counted(self):
        self.read(db="previous-database")
        self.restart(planned=True)
        self.read(db="previous-database")
        self.restart(planned=False)
        self.assertTrue(self.line().startswith(
            f"{self.SPAN}, cut by 2 starts of the hub (1 with the copies before it not counted): 1 sent to apps "))

    def test_the_line_holds_no_text_of_a_row_a_login_or_a_file(self):
        marker = "zq-marker-7f3a"
        hub.q("UPDATE tasks SET title=? WHERE id=?", (marker, self.tid))
        hub.q("INSERT INTO agents(name,last_seen,pubkey) VALUES(?,2,?)", (marker, marker))
        hub.kv_set("fleet_id", marker)
        hub.q("INSERT INTO state_changes(entity_kind,entity_key,op,payload_json,updated_at) "
              "VALUES('reset','state','reset',?,1)", (marker,))         # no JSON: its cause has no name
        with patch.dict(hub.MCP, problems={marker: marker}):
            hub.mcp_forget(marker)
        path = os.path.join(self.tmp.name, marker + ".md")
        with open(path, "w") as file:
            file.write(marker)
        self.assertTrue(self.read(db=marker))
        self.assertTrue(self.read())
        before = hub.cursor_mask([[marker, "a digest"]])
        self.assertNotEqual(hub.cursor_mask([[marker + "-2", "a digest"]]), before)
        line = self.line()
        self.assertNotIn(marker, line)
        self.assertNotIn(marker[:9], line)
        self.assertIn("Login mark moved: 2 (can be too high).", line)
        self.assertRegex(line, r"Reset rows written: 3 \((kv|mcp_forget|no cause named) 1, .* 1, .* 1\)\.$")

    def rows(self):
        """The lines of the count in the hub's log, the oldest first."""
        return [row["what"] for row in hub.q("SELECT what FROM log WHERE what GLOB 'Full copies*' ORDER BY id")]

    def causes(self, names):
        """One reset row for each of these made-up causes."""
        for name in names:
            hub.q("INSERT INTO state_changes(entity_kind,entity_key,op,payload_json,updated_at) "
                  "VALUES('reset','state','reset',?,1)", (json.dumps({"cause": name}),))

    def test_a_line_that_the_log_would_cut_says_there_how_many_causes_it_leaves_out(self):
        cut = []
        for n in range(1, 13):
            names = [f"made_up_table_{i:02}" for i in range(n)]
            self.causes(names)
            printed = self.at_time(self.HOUR + 3600 * n).rstrip("\n")
            row = self.rows()[-1]
            with self.subTest(causes=n):
                self.assertTrue(printed.endswith(f"written: {n} ({', '.join(name + ' 1' for name in names)})."),
                                "the hub's journal does not have the whole line")
                self.assertLessEqual(len(row), 400)
                if len(printed) <= 400:
                    self.assertEqual(row, printed)
                    continue
                cut.append(n)
                self.assertRegex(row, r", and \d+ others?\)\.$", "the log's row is cut with no word of it")
                named, left = row[:row.rindex(", and ")], int(row.split()[-2])
                self.assertTrue(printed.startswith(named + ", "))
                self.assertEqual(named.count("made_up_table_") + left, n)
                self.assertGreater(len(f"{named}, {names[n - left]} 1, and {left - 1} others)."), 400,
                                   "the row has room for one more cause")
        self.assertIn(12, cut)
        self.assertNotIn(1, cut)

    def test_the_logs_row_keeps_the_causes_of_the_copies_before_those_of_the_rows(self):
        rare = ("no journal", "empty journal", "another database", "cursor ahead of the journal",
                "many rows of older tasks")
        for name in rare:
            hub.full_copy(name)
        self.causes(["+".join(f"a_made_up_function_{i:02}" for i in range(20)), "kv"])
        printed = self.at_time(self.HOUR + 3600).rstrip("\n")
        self.assertGreater(len(printed), 700)
        self.assertEqual(self.rows(), [printed[:printed.index("written: 2 (")] + "written: 2 (and 2 others)."])
        self.restart(planned=False)                     # and with the longest words before the lists too
        for name in rare:
            hub.full_copy(name)
        printed = self.at_time(self.HOUR + 7200).rstrip("\n")
        self.assertGreater(len(printed), 400)
        self.assertLessEqual(len(self.rows()[-1]), 400)
        self.assertRegex(self.rows()[-1], r"cursor too old 0, .*, and \d others?\)\. Reads .* \(and 1 other\)\.$")

    def test_a_cause_of_an_hour_before_leaves_no_zero_in_a_later_line(self):
        self.read(db="previous-database")
        self.assertIn("another database 1", self.line())
        self.restart(planned=True)
        self.assertIn(": 0 sent to apps (reset row 0, more than 512 marks 0, external change 0, cursor too old 0). ",
                      self.at_time(self.HOUR + 7200))

    def test_a_clock_that_went_ahead_and_came_back_stops_no_line(self):
        for at in (self.HOUR + 86400, self.HOUR + 3600, self.HOUR + 3605, self.HOUR + 7200):
            with patch.object(hub, "now", lambda: at), contextlib.redirect_stdout(io.StringIO()):
                hub.tick()
        self.assertEqual([row[:row.index(" UTC")] for row in self.rows()], [
            "Full copies, 2027-01-15 08:00:00 to 2027-01-16 08:00:00",
            "Full copies, 2027-01-16 08:00:00 to 2027-01-15 09:00:00",      # the two times say what the clock did
            "Full copies, 2027-01-15 09:00:00 to 2027-01-15 10:00:00"])

    def test_a_line_whose_write_fails_loses_nothing_and_counts_nothing_twice(self):
        self.read(db="previous-database")
        self.restart(planned=True)
        self.read()                                     # one copy in the records, and one in memory
        write = hub.log_row

        def half(agent, what):
            write(agent, what)
            raise sqlite3.OperationalError("made up: database or disk is full")
        with patch.object(hub, "log_row", half), self.assertRaises(sqlite3.OperationalError):
            self.at_time(self.HOUR + 3600)
        self.assertEqual(self.rows(), [])
        line = self.line(self.HOUR + 3605)
        self.assertIn(", cut by 1 start of the hub: 2 sent to apps (reset row 1, ", line)
        self.assertIn(", another database 1). ", line)
        self.assertIn("Reset rows written: 1 (hub start 1).", line)
        self.assertIn(": 0 sent to apps ", self.at_time(self.HOUR + 7200))

    def test_a_fault_of_the_count_stops_no_stop_of_the_hub(self):
        self.read(db="previous-database")
        hub.kv_set("error_reports_running", "made up")
        hub.q("CREATE TRIGGER made_up_fault BEFORE INSERT ON state_counts WHEN NEW.kind='copies' "
              "BEGIN SELECT RAISE(ABORT,'made up'); END")
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            self.restart(planned=True)
        self.assertIn("made up", said.getvalue())       # the fault came, and is said
        hub.q("DROP TRIGGER made_up_fault")
        self.assertIsNone(hub.kv_get("error_reports_running"))
        self.assertIn(", cut by 1 start of the hub (1 with the copies before it not counted): 0 sent to apps ",
                      self.line())

    # ---- the changes of the registered logins (B-1064)
    CLASSES = ("renewed by the hub", "tool connect", "Google connect", "saved", "practice key", "removed", "any other")
    REF = "bws://" + "0" * 8 + "-0000-0000-0000-" + "0" * 12
    hours = 0

    def logins(self):
        """The changes of the registered logins since the last look at them, by their class: the line of a next hour."""
        self.hours += 1
        line = self.at_time(self.HOUR + 3600 * self.hours)
        said = re.search(r"\. Logins changed: (\d+)(?: \(([^)]*)\))?\. Login mark moved: \d+ \(can be too high\)\. ",
                         line)
        self.assertIsNotNone(said, "the line has no count of the logins' changes")
        counts = {name: int(n) for name, n in (part.rsplit(" ", 1) for part in (said[2] or "").split(", ") if part)}
        self.assertEqual([*counts], [name for name in self.CLASSES if name in counts])
        self.assertEqual(sum(counts.values()), int(said[1]))
        return counts

    def tool(self):
        hub.mcp_store({"servers": {"crm": {"client_id": "cid", "refresh_token": "refresh-token-0000", "connected_at": 1,
                                           "token_endpoint": "https://mcp.example.org/token"}}})
        hub.mcp_fingerprints("crm", "refresh-token-0000", None)

    def renew(self, token):
        """The hub renews the tool's sign-in, and the tool's server gives this refresh token."""
        hub.MCP["tokens"].clear()
        with patch.object(hub.mcp, "refresh", return_value={"access_token": "access-of-" + token, "refresh_token": token,
                                                            "expires_at": int(hub.now()) + 3600}):
            hub.mcp_access("crm")

    @staticmethod
    def item(digit):
        return [{"kind": "password", "len": 12, "hash": digit * 64}]

    def test_a_sign_in_that_the_hub_renews_is_one_change_also_when_an_old_row_goes_out(self):
        self.tool()
        self.assertEqual(self.logins(), {"tool connect": 1})
        held = []
        for n in range(1, 8):
            self.renew(f"refresh-token-{n:04}")
            held.append(hub.q1("SELECT COUNT(*) n FROM secrets")["n"])
            self.assertEqual(self.logins(), {"renewed by the hub": 1}, f"renewal {n}")
        self.assertEqual(held[-4:], [held[2]] * 4)      # from the fourth on, one row in and one out
        self.renew("refresh-token-0007")                # the server gave the token that it had
        self.assertEqual(self.logins(), {})
        for n in range(8, 11):
            self.renew(f"refresh-token-{n:04}")
        self.assertEqual(self.logins(), {"renewed by the hub": 3})

    def test_each_other_change_of_the_logins_is_one_of_its_own_class(self):
        def post(digit):
            code, said = self.request("/secrets", {"label": "a-made-up-login", "salt": "0" * 16, "hash": digit * 64,
                                                   "len": 12, "username": "somebody"})
            self.assertEqual(code, 200, said)
        for what, change, name in (
                ("a tool's first Connect", self.tool, "tool connect"),
                ("a Google connect", lambda: hub.google_fingerprints(
                    "somebody@example.org", "google-refresh-token-0001", "google-client-secret-0001"), "Google connect"),
                ("a new secret of the Google app, with no Connect", lambda: hub.google_fingerprints(
                    "", None, "google-client-secret-0002"), "any other"),
                ("a new login", lambda: hub.register_fingerprints(self.REF, self.item("a")), "saved"),
                ("a changed login", lambda: hub.register_fingerprints(self.REF, self.item("b"), newest=True), "saved"),
                ("a new login with the owner's form", lambda: post("c"), "saved"),
                ("a changed login with the owner's form", lambda: post("d"), "saved"),
                ("the practice key", hub.practice_key, "practice key"),
                ("a removed login", lambda: hub.q("DELETE FROM secrets WHERE id=(SELECT MIN(id) FROM secrets)"),
                 "removed"),
                ("a write that says no cause", lambda: hub.q(
                    "UPDATE secrets SET hash=? WHERE id=(SELECT MAX(id) FROM secrets)", ("e" * 64,)), "any other")):
            with self.subTest(what):
                change()
                self.assertEqual(self.logins(), {name: 1})

    def test_a_write_that_leaves_the_logins_as_they_are_is_no_change(self):
        self.tool()
        hub.google_fingerprints("somebody@example.org", "google-refresh-token-0001", "google-client-secret-0001")
        hub.practice_key()
        hub.register_fingerprints(self.REF, self.item("a"), newest=True)
        self.logins()
        tag = f"{hub.SCAN_VERSION}:{'0' * 16}:{'0' * 2 * hub.SCAN_MARKS}:0"
        for what, write in (
                ("a search tag", lambda: hub.q("UPDATE secrets SET tag=? WHERE id=(SELECT MIN(id) FROM secrets)", (tag,))),
                ("a login with its search tag", lambda: hub.register_fingerprints(
                    self.REF, [dict(self.item("a")[0], tag=tag)])),
                ("the same value again, as the newest row", lambda: hub.register_fingerprints(
                    self.REF, self.item("a"), newest=True)),
                ("the same Google connect", lambda: hub.google_fingerprints(
                    "somebody@example.org", "google-refresh-token-0001", "google-client-secret-0001")),
                ("the same tool", lambda: hub.mcp_fingerprints("crm", "refresh-token-0000", None)),
                ("the practice key that is there", hub.practice_key)):
            with self.subTest(what):
                write()
                self.assertEqual(self.logins(), {})

    def test_a_new_login_while_a_slow_copy_runs_is_one_change(self):
        real, inside, go, first = hub.scrub, threading.Event(), threading.Event(), []

        def slow(value, *args, **kwargs):
            if threading.current_thread() is not threading.main_thread() and not first:
                first.append(1)
                inside.set()
                go.wait(5)
            return real(value, *args, **kwargs)
        self.state()
        with patch.object(hub, "scrub", slow):
            copy_of_before = threading.Thread(target=self.state)
            copy_of_before.start()
            self.assertTrue(inside.wait(5))
            hub.register_fingerprints(self.REF, self.item("a"))
            self.state()                                # a newer copy ends first
            go.set()
            copy_of_before.join(5)
        self.state()
        self.assertGreater(hub.FULL_COPIES["login mark"], 1, "the slow copy did not move the mark back")
        self.assertEqual(self.logins(), {"saved": 1})

    def test_a_planned_stop_of_the_hub_keeps_the_changes_of_the_logins(self):
        self.tool()
        self.renew("refresh-token-0001")
        hub.q("DELETE FROM secrets WHERE id=(SELECT MIN(id) FROM secrets)")     # the stop is the first look after it
        self.restart(planned=True)
        self.renew("refresh-token-0002")
        self.assertEqual(self.logins(), {"renewed by the hub": 2, "tool connect": 1, "removed": 1})
        self.assertEqual(self.logins(), {}, "a change counted twice")

    def test_writes_that_a_transaction_takes_back_are_no_change_of_the_logins(self):
        with self.assertRaises(ZeroDivisionError), hub.transaction():
            hub.register_fingerprints(self.REF, self.item("a"))
            1 / 0
        self.assertEqual(self.logins(), {})
        with hub.transaction():
            hub.register_fingerprints(self.REF, self.item("a"))
        self.assertEqual(self.logins(), {"any other": 1})       # counted after the commit, where no writer names it

    def test_a_fault_of_the_count_stops_no_write_of_a_login(self):
        with patch.object(hub, "secret_key", side_effect=sqlite3.OperationalError("made up")):
            hub.register_fingerprints(self.REF, self.item("a"))
        self.assertEqual(self.logins(), {"any other": 1})

    def test_the_line_names_the_classes_of_the_logins_and_nothing_of_a_login(self):
        marker = "zq-marker-7f3a"
        hub.register_fingerprints(marker, [{"kind": marker, "len": 14, "hash": "a" * 64}])
        hub.google_fingerprints(marker + "@example.org", marker + "-token", marker + "-secret")
        hub.mcp_fingerprints(marker, marker + "-tool", None, rotated=True)
        line = self.line()
        self.assertIn(" Logins changed: 3 (renewed by the hub 1, Google connect 1, saved 1). ", line)
        self.assertNotIn(marker[:9], line)
        self.assertNotIn("a" * 8, line)

    def test_a_login_that_a_thread_saves_inside_logins_held_is_counted(self):
        """Bug: the thread holds the logins that it read before (SCRUB), and the look at them took these for the ones
        of now: the save was no change, or one of another class later."""
        with hub.logins_held(hub.secret_key()):
            hub.register_fingerprints(self.REF, self.item("a"))
        self.assertEqual(self.logins(), {"saved": 1})

    def test_the_first_look_of_a_start_holds_the_lock(self):
        """Bug: the look at the start ran without LOCK, so a login that another thread wrote then could be counted
        twice, or not at all."""
        read, looks = hub.secret_key, []

        def looked(*args, **kwargs):
            looks.append(hub.LOCK._is_owned())
            return read(*args, **kwargs)
        with patch.object(hub, "secret_key", looked):
            self.restart(planned=False)
        self.assertEqual(looks, [True])

    def test_a_look_inside_the_moment_of_a_read_leaves_the_logins_to_the_next_look(self):
        """The read has the rows of its own moment, also when another thread saved a login since."""
        moment = sqlite3.connect(":memory:")
        self.addCleanup(moment.close)
        moment.row_factory = sqlite3.Row
        hub.register_fingerprints(self.REF, self.item("a"))
        hub.DB.backup(moment)
        hub.register_fingerprints(self.REF, self.item("b"))
        with patch.object(hub.SNAP, "conn", moment):
            hub.login_look()
        self.assertEqual(self.logins(), {"saved": 2})

    def test_an_error_in_the_middle_of_a_change_goes_on_and_the_next_change_has_its_own_name(self):
        with self.assertRaises(ZeroDivisionError), hub.login_change("Google connect"):
            hub.register_fingerprints(self.REF, self.item("a"))
            1 / 0
        self.assertEqual(self.logins(), {"Google connect": 1})
        hub.register_fingerprints(self.REF, self.item("b"))
        self.assertEqual(self.logins(), {"saved": 1})

    def test_the_logs_row_has_the_changes_of_the_logins_before_the_causes_of_the_rows(self):
        hub.FULL_COPIES.update(dict.fromkeys(self.CLASSES, 10 ** 6))
        self.causes(["+".join(f"a_made_up_function_{i:02}" for i in range(20)), "kv"])
        printed = self.at_time(self.HOUR + 3600).rstrip("\n")
        self.assertGreater(len(printed), 700)
        row = self.rows()[-1]
        self.assertLessEqual(len(row), 400)
        self.assertRegex(row, r" Logins changed: 7000000 \(renewed by the hub 1000000, .*and \d others?\)\. .* Reset rows written: 2 "
                              r"\(and 2 others\)\.$")

    def test_a_pass_of_the_timers_writes_the_line(self):
        for at in (self.HOUR + 1800, self.HOUR + 3601, self.HOUR + 3606):
            with patch.object(hub, "now", lambda: at), contextlib.redirect_stdout(io.StringIO()):
                hub.tick()
        lines = [row["what"] for row in hub.q("SELECT what FROM log WHERE what GLOB 'Full copies*'")]
        self.assertEqual(len(lines), 1, "the passes of the timers wrote no line of the hour, or more than one")
        self.assertIn("2027-01-15 08:00:00 to 2027-01-15 09:00:01 UTC: 0 sent to apps", lines[0])


class LoginMark(FullCopies):
    """The login mark (`mask` of the owner's state): an app keeps its older rows only while it sees the same one, and
    loads about 1 GB again when it moves (B-1064). A sign-in of a connected tool that the hub itself renews moves it
    no more, and every other change of the logins does. All values here are made up."""
    CUT = "The hub's record of the sign-ins that ended is full, or a part of it is gone."

    def setUp(self):
        super().setUp()
        self.tool()
        self.now = 0

    def mark(self):
        mark = self.state()["mask"]
        self.assertEqual(self.state("?view=mobile&since=0")["mask"], mark, "the phone has another mark")
        return mark

    def renewed(self, times=1):
        for _ in range(times):
            self.now += 1
            self.renew(f"refresh-token-{self.now:04}")

    def kept(self, times=1):
        """The mark, which so many renewals leave as it was."""
        mark = self.mark()
        for _ in range(times):
            self.renewed()
            self.assertEqual(self.mark(), mark, f"renewal {self.now} of the tool's sign-in moved the login mark")
        return mark

    def moves(self, change):
        """This change moves the mark, also after renewals that did not, and the renewals after it leave the new one."""
        before = self.kept(5)
        change()
        after = self.mark()
        self.assertNotEqual(after, before, "the change did not move the login mark")
        self.assertEqual(self.mark(), after, "the mark moved twice for one change")
        self.assertEqual(self.kept(), after)

    def rows_of(self, token):
        """The rows of the table secrets with this token of the tool."""
        salt = hub.fingerprint_salt(hub.fingerprint_label("mcp", "token crm"))
        return hub.q("SELECT id, salt, hash FROM secrets WHERE salt=? AND hash=?",
                     (salt, hashlib.sha256((salt + token).encode()).hexdigest()))

    # ---- a renewal by the hub
    def test_a_sign_in_that_the_hub_renews_moves_no_mark_while_fewer_than_four_are_held(self):
        self.kept(hub.MCP_TOKEN_ROWS - 1)
        self.assertEqual(len(self.rows_of("refresh-token-0000")), 1, "the first token left already")

    def test_a_sign_in_that_the_hub_renews_moves_no_mark_when_the_oldest_token_goes(self):
        self.renewed(hub.MCP_TOKEN_ROWS - 1)
        mark = self.kept(4)
        self.assertEqual([len(self.rows_of(f"refresh-token-{n:04}")) for n in range(8)], [0] * 4 + [1] * 4)
        self.assertEqual(self.kept(12), mark)
        self.assertIn("refresh-token-0019", json.dumps(hub.mcp_saved()[0]))
        tid = self.insert_task()
        hub.q("UPDATE tasks SET title='It is refresh-token-0019' WHERE id=?", (tid,))
        self.assertNotIn("refresh-token-0019", json.dumps(self.state()))

    def test_two_tools_whose_sign_ins_the_hub_renews_move_no_mark(self):
        hub.mcp_fingerprints("other", "other-token-0000", "other-client-secret")
        mark = self.mark()
        for n in range(1, 8):
            self.renewed()
            hub.mcp_fingerprints("other", f"other-token-{n:04}", "", rotated=True)
        self.assertEqual(self.mark(), mark)

    # ---- what still moves it at once
    def test_a_new_login_that_the_owner_saves_moves_the_mark(self):
        def save():
            code, said = self.request("/secrets", {"label": "a-made-up-login", "salt": "0" * 16, "hash": "a" * 64,
                                                   "len": 12, "username": "somebody"})
            self.assertEqual(code, 200, said)
        self.moves(save)

    def test_a_new_login_of_an_agents_vault_moves_the_mark(self):
        def save():
            with patch.object(hub.Handler, "allowed", lambda *_, **__: True), \
                    patch.object(hub, "read_secrets", lambda agent: [(self.REF, "MADE_UP")]):
                code, said = self.request("/helper/vault/manager/fingerprints",
                                          {"login": self.REF, "fingerprints": self.item("a")})
            self.assertEqual((code, said.get("stored")), (200, 1), said)
        self.moves(save)

    def test_a_changed_login_moves_the_mark(self):
        hub.register_fingerprints(self.REF, self.item("a"))
        self.moves(lambda: hub.register_fingerprints(self.REF, self.item("b"), newest=True))

    def test_a_removed_login_moves_the_mark(self):
        hub.register_fingerprints(self.REF, self.item("a"))
        self.moves(lambda: hub.q("DELETE FROM secrets WHERE hash=?", ("a" * 64,)))

    def test_a_removed_tool_whose_sign_in_the_hub_renewed_moves_the_mark(self):
        self.moves(lambda: hub.q("DELETE FROM secrets WHERE label='mcp token crm'"))

    def test_the_newest_token_alone_that_goes_moves_the_mark(self):
        """The logins are then those of before the renewal, whose mark the hub still keeps."""
        self.renewed()
        mark = self.kept()
        hub.q("DELETE FROM secrets WHERE id=(SELECT MAX(id) FROM secrets)")
        self.assertNotEqual(self.mark(), mark)

    def test_the_first_connect_of_a_tool_moves_the_mark(self):
        self.moves(lambda: hub.mcp_fingerprints("other", "other-token-0000", "other-client-secret"))

    def test_a_tool_that_the_owner_connects_again_moves_the_mark(self):
        self.moves(lambda: hub.mcp_fingerprints("crm", "refresh-token-by-hand", None))

    def test_a_google_connect_moves_the_mark(self):
        self.moves(lambda: hub.google_fingerprints("somebody@example.org", "google-refresh-token-0001",
                                                   "google-client-secret-0001"))

    def test_the_practice_key_moves_the_mark(self):
        self.moves(hub.practice_key)

    def test_a_change_that_no_writer_named_moves_the_mark(self):
        self.moves(lambda: hub.q("INSERT INTO secrets(label,salt,hash,len) VALUES('a-made-up-login',?,?,12)",
                                 ("0" * 16, "a" * 64)))

    def test_a_login_that_is_written_over_moves_the_mark_and_ends_the_proof(self):
        """No writer of the hub does it. The value of before is then a login no more, and the record does not have it."""
        mark = self.kept(5)
        hub.q("UPDATE secrets SET hash=? WHERE id=(SELECT MAX(id) FROM secrets)", ("e" * 64,))
        self.assertNotEqual(self.mark(), mark)
        self.proves_nothing()

    def test_a_row_that_looks_like_a_renewal_and_that_no_renewal_wrote_moves_the_mark(self):
        def like():
            hub.q("INSERT INTO secrets(label,salt,hash,len) SELECT label,salt,?,len FROM secrets "
                  "WHERE label='mcp token crm' LIMIT 1", ("f" * 64,))
            hub.q("DELETE FROM secrets WHERE id=(SELECT MIN(id) FROM secrets WHERE label='mcp token crm')")
        self.moves(like)

    # ---- a restart, and a change that the hub did not see
    def test_a_restart_knows_which_changes_were_renewals(self):
        mark = self.kept(5)
        for planned in (True, False):
            self.restart(planned)
            self.assertEqual(self.mark(), mark, "a start of the hub moved the login mark")
            self.assertEqual(self.kept(5), mark)

    def test_a_change_while_the_hub_was_down_moves_the_mark(self):
        mark = self.kept(5)
        hub.LOGINS_SEEN[0] = None               # the process ends, and other code writes
        hub.q("INSERT INTO secrets(label,salt,hash,len) VALUES('a-made-up-login',?,?,12)", ("0" * 16, "a" * 64))
        self.restart(planned=False)
        self.assertNotEqual(self.mark(), mark)
        self.kept()

    def test_an_older_release_on_the_same_records_costs_one_move(self):
        """It registers a renewed token and drops the oldest with no word of the mark. The trigger is in the records, so
        the token that it dropped is known when it comes back."""
        mark = self.kept(4)
        with patch.object(hub, "login_mark_move", lambda *_: None), \
                patch.object(hub, "login_unseen", lambda _: False):
            self.renewed(2)
        self.restart(planned=True)
        after = self.mark()
        self.assertNotEqual(after, mark)
        self.assertEqual(self.kept(3), after)
        self.renew("refresh-token-0002")        # one that the older release dropped
        self.assertNotEqual(self.mark(), after)

    def test_a_mark_that_the_records_did_not_take_is_a_new_one(self):
        mark = self.kept(5)
        hub.q("CREATE TRIGGER made_up_fault BEFORE UPDATE ON kv WHEN NEW.k='login_marks' "
              "BEGIN SELECT RAISE(ABORT,'made up'); END")
        self.renewed()                          # the renewal goes on
        self.assertEqual(len(self.rows_of(f"refresh-token-{self.now:04}")), 1)
        while_down = self.mark()
        self.assertNotEqual(while_down, mark)
        hub.q("DROP TRIGGER made_up_fault")
        self.restart(planned=False)
        self.assertNotIn(self.kept(5), (mark, while_down))

    def test_a_new_login_whose_mark_the_records_did_not_take_moves_it_at_the_next_renewal(self):
        """The records take no mark from the save on, until the middle of the renewal."""
        mark, real = self.kept(5), hub.register_fingerprints
        hub.q("CREATE TRIGGER made_up_fault BEFORE UPDATE ON kv WHEN NEW.k='login_marks' "
              "BEGIN SELECT RAISE(ABORT,'made up'); END")
        real(self.REF, self.item("a"))

        def then_it_takes_them(login, items, **more):
            hub.q("DROP TRIGGER made_up_fault")
            return real(login, items, **more)
        with patch.object(hub, "register_fingerprints", then_it_takes_them):
            self.renewed()
        self.assertNotEqual(self.mark(), mark)
        self.kept()

    def test_a_mark_that_the_records_lost_is_a_new_one(self):
        for text in (None, "", "no JSON", "[]", "[[], 0]", "[[[1, 2]], 0]", '[[["a", "b", "c"]], 0]', '[[["a", "b"]], "0"]'):
            with self.subTest(text):
                hub.q("DELETE FROM logins_gone")
                hub.q("DELETE FROM kv WHERE k IN ('login_marks','logins_gone_rows')")
                marks = [self.kept(5)]
                hub.kv_set("login_marks", text)
                for _ in range(3):
                    marks.append(self.mark())
                    self.renewed()
                self.assertEqual(len({*marks, self.mark()}), 5)

    def stops_nothing(self, record):
        """With these bytes as the record of the marks, the Mac's and the phone's read and the next renewals go on."""
        def spoil():
            hub.q("UPDATE kv SET v=CAST(? AS TEXT) WHERE k='login_marks'", (record,))
        marks = [self.kept(5)]
        for suffix in ("", "?view=mobile&since=0"):
            with self.subTest(suffix or "state"):
                spoil()
                marks.append(self.state(suffix)["mask"])
        spoil()
        for n in range(2):
            with self.subTest(renewal=n):
                self.renewed()
                self.assertEqual(len(self.rows_of(f"refresh-token-{self.now:04}")), 1)
                marks.append(self.mark())
        self.assertEqual(len(set(marks)), 5)

    def test_a_mark_that_is_no_text_stops_no_read_of_the_state_and_no_renewal(self):
        """The bytes of the record are no UTF-8, and SQLite gives an error for such a text."""
        self.stops_nothing(b"[[\xff],0]")

    def test_a_mark_that_is_nested_too_deep_stops_no_read_of_the_state_and_no_renewal(self):
        """Bug: Python gives a RecursionError for such a JSON text, and each read of the state answered 500."""
        self.stops_nothing(b"[" * 200_000)

    # ---- a mixed moment
    def test_a_login_that_came_before_a_renewal_with_no_look_between_moves_the_mark(self):
        def both():
            hub.q("INSERT INTO secrets(label,salt,hash,len) VALUES('a-made-up-login',?,?,12)", ("0" * 16, "a" * 64))
            self.renewed()
        self.moves(both)

    def test_a_login_that_comes_inside_a_renewal_moves_the_mark(self):
        real = hub.register_fingerprints

        def with_another(login, items, **more):
            real(self.REF, self.item("a"))
            return real(login, items, **more)

        def both():
            with patch.object(hub, "register_fingerprints", with_another):
                self.renewed()
        self.moves(both)

    def test_a_login_that_leaves_inside_a_renewal_moves_the_mark(self):
        """Another tool's, and one of the same tool that the renewal does not drop."""
        hub.register_fingerprints(self.REF, self.item("a"))
        for what, gone in (("another login", "hash='" + "a" * 64 + "'"),
                           ("the same tool", "id=(SELECT MAX(id) FROM secrets WHERE label='mcp token crm')")):
            real = hub.register_fingerprints

            def with_a_removal(login, items, **more):
                hub.q(f"DELETE FROM secrets WHERE {gone}")
                return real(login, items, **more)

            def both():
                with patch.object(hub, "register_fingerprints", with_a_removal):
                    self.renewed()
            with self.subTest(what):
                self.moves(both)

    def test_a_renewal_inside_another_change_or_an_open_transaction_moves_the_mark(self):
        def inside(block):
            with block:
                self.now += 1
                hub.mcp_fingerprints("crm", f"refresh-token-{self.now:04}", "", rotated=True)
        self.moves(lambda: inside(hub.login_change("saved")))
        self.moves(lambda: inside(hub.transaction()))

    def test_an_error_inside_a_renewal_moves_the_mark(self):
        real = hub.q

        def full(sql, *args):
            if sql.startswith("DELETE FROM secrets"):
                raise sqlite3.OperationalError("made up: database or disk is full")
            return real(sql, *args)

        def fails():
            with patch.object(hub, "q", full), self.assertRaises(sqlite3.OperationalError):
                self.now += 1
                hub.mcp_fingerprints("crm", f"refresh-token-{self.now:04}", "", rotated=True)
        self.moves(fails)

    # ---- a slow copy
    def test_a_slow_copy_of_before_a_renewal_has_the_same_mark_and_not_the_new_token(self):
        """It read its rows and its logins before the renewal, and ends after it. A row that is written after the
        renewal, with the new token in it, is not in the copy: a copy reads its logins after its rows."""
        self.renewed(5)
        for shape in ("", "?view=mobile&since=0"):
            real, read, go, first = hub.scrub, threading.Event(), threading.Event(), []

            def slow(value, *args, **kwargs):
                if threading.current_thread() is not threading.main_thread() and not first:
                    first.append(hub.SCRUB.key)         # the logins that this copy is masked with
                    read.set()
                    go.wait(5)
                return real(value, *args, **kwargs)
            copy, before = [], self.mark()
            with self.subTest(shape or "state"), patch.object(hub, "scrub", slow):
                of_before = hub.secret_key()
                slow_copy = threading.Thread(target=lambda: copy.append(self.state(shape)))
                slow_copy.start()
                self.assertTrue(read.wait(5))
                self.renewed()
                token = f"refresh-token-{self.now:04}"
                tid = self.insert_task()
                hub.q("UPDATE tasks SET title=? WHERE id=?", (f"It is {token}", tid))
                go.set()
                slow_copy.join(5)
                self.assertEqual(first, [of_before], "the copy was not masked with the logins of before")
                self.assertNotIn(token, json.dumps(copy))
                self.assertNotIn(tid, [task["id"] for task in copy[0]["tasks"]])
                self.assertEqual(copy[0]["mask"], before)
                newer = self.state(shape)
                self.assertIn(tid, [task["id"] for task in newer["tasks"]])
                self.assertNotIn(token, json.dumps(newer))
                self.assertEqual(newer["mask"], before)

    def test_a_copy_that_reads_its_logins_after_a_renewal_masks_the_new_token(self):
        """The renewal comes between the rows of the copy and its logins."""
        self.renewed(5)
        for shape in ("", "?view=mobile&since=0"):
            real, done, before = hub.owner_computer, [], self.mark()

            def then_a_renewal():
                if not done:
                    done.append(1)
                    self.renewed()
                return real()
            with self.subTest(shape or "state"), patch.object(hub, "owner_computer", then_a_renewal):
                self.assertEqual(self.state(shape)["mask"], before)
                self.assertEqual(done, [1])
                self.assertEqual(self.mark(), before)

    def test_a_slow_copy_of_before_a_new_login_has_the_mark_of_before(self):
        mark, of_before = self.kept(), hub.secret_key()
        hub.register_fingerprints(self.REF, self.item("a"))
        self.assertEqual(hub.cursor_mask(of_before), mark)
        self.assertNotEqual(self.mark(), mark)
        for digit in "bcdef0123":               # more changes than the hub keeps marks for
            hub.register_fingerprints(self.REF, self.item(digit))
        self.assertNotEqual(hub.cursor_mask(of_before), mark)

    # ---- a value that the hub held before
    def test_a_token_that_another_login_has_moves_the_mark(self):
        value = "refresh-token-of-two"
        salt = hub.fingerprint_salt(hub.fingerprint_label(self.REF, "password"))
        hub.register_fingerprints(self.REF, [{"kind": "password", "len": len(value),
                                              "hash": hashlib.sha256((salt + value).encode()).hexdigest()}])
        self.moves(lambda: self.renew(value))

    def test_a_token_that_a_renewal_dropped_moves_the_mark_when_it_comes_back(self):
        self.renewed(8)
        self.assertEqual(self.rows_of("refresh-token-0002"), [])
        self.moves(lambda: self.renew("refresh-token-0002"))

    def test_a_token_that_left_by_another_path_moves_the_mark_when_it_comes_back(self):
        hub.mcp_fingerprints("other", "other-token-0000", None)
        hub.q("DELETE FROM secrets WHERE label='mcp token other'")
        self.moves(lambda: self.renew("other-token-0000"))

    # ---- the record of the logins that left
    def cut(self):
        return [row["what"] for row in hub.q("SELECT what FROM log WHERE agent='hub'") if row["what"].startswith(self.CUT)]

    def proves_nothing(self, words=1):
        """Each renewal from now on moves the mark, also after a restart, and the log says it so often."""
        marks = [self.mark()]
        for n in range(4):
            self.renewed()
            marks.append(self.mark())
            if n == 1:
                self.restart(planned=True)
        self.assertEqual(len(set(marks)), 5, "a renewal moved no mark, with no record that proves anything")
        said = self.cut()
        self.assertEqual(len(said), words)
        for line in said:
            self.assertLess(len(line), 400)
            self.assertNotIn("crm", line)
            self.assertNotRegex(line, "[0-9a-f]{16}|refresh-token")

    def test_a_record_that_lost_a_row_proves_nothing_any_more(self):
        self.kept(6)
        hub.q("DELETE FROM logins_gone WHERE hash=(SELECT MIN(hash) FROM logins_gone)")
        self.proves_nothing()

    def test_a_record_that_lost_a_row_before_another_change_proves_nothing_either(self):
        self.kept(6)
        hub.q("DELETE FROM logins_gone")
        hub.register_fingerprints(self.REF, self.item("a"))
        self.proves_nothing()

    def comes_back_after_its_row_was_lost(self, fault="kv_set", what=None):
        """A token whose row is lost comes back when another login that left has taken its place in the count, and an
        app can hold an older row that shows it. With `what`, the function `fault` of the hub fails once for it, in the
        look before that other login leaves."""
        def save(digit):
            code, said = self.request("/secrets", {"label": "a-made-up-login", "salt": "0" * 16, "hash": digit * 64,
                                                   "len": 12})
            self.assertEqual(code, 200, said)

        def rows():
            return hub.q1("SELECT COUNT(*) n FROM logins_gone")["n"]

        def lose(token):
            salt = hub.fingerprint_salt(hub.fingerprint_label("mcp", "token crm"))
            before = rows()
            hub.q("DELETE FROM logins_gone WHERE hash=?", (hashlib.sha256((salt + token).encode()).hexdigest(),))
            self.assertEqual(rows(), before - 1)
        save("a")
        self.kept(6)
        kept = rows()
        lose("refresh-token-0001")
        real, failed = getattr(hub, fault), []

        def fails_once(first, *args):
            if first == what and not failed:
                failed.append(hub.q1("SELECT COUNT(*) n FROM secrets WHERE hash=?", ("a" * 64,))["n"])
                raise sqlite3.OperationalError("made up")
            return real(first, *args)
        with patch.object(hub, fault, fails_once):
            save("b")           # another value of the same login
        self.assertEqual(failed, [1] if what else [], "the fault was not in the look before the login left")
        self.assertEqual(rows(), kept)
        mark = self.mark()
        self.renew("refresh-token-0001")
        self.assertNotEqual(self.mark(), mark)
        self.assertEqual(len(self.cut()), 1)

    def test_a_lost_row_is_seen_also_when_another_login_that_leaves_takes_its_place_in_the_count(self):
        self.comes_back_after_its_row_was_lost()

    def test_a_lost_row_is_seen_also_when_the_look_after_the_loss_cannot_count_the_record(self):
        self.comes_back_after_its_row_was_lost("read_rows", "SELECT count(*) FROM logins_gone")

    def test_a_lost_row_is_seen_also_when_the_records_do_not_take_what_the_look_after_the_loss_found(self):
        self.comes_back_after_its_row_was_lost("kv_set", "login_marks")

    def test_a_row_that_came_with_no_change_of_the_logins_is_counted_too(self):
        """The owner saves the value of the newest login again: its old row leaves, and the logins are as they were."""
        self.kept(6)
        hub.register_fingerprints(self.REF, self.item("a"))
        mark, kept = self.mark(), hub.q1("SELECT COUNT(*) n FROM logins_gone")["n"]
        hub.register_fingerprints(self.REF, self.item("a"), newest=True)
        self.assertEqual((self.mark(), hub.q1("SELECT COUNT(*) n FROM logins_gone")["n"]), (mark, kept + 1))
        hub.q("DELETE FROM logins_gone WHERE hash<>? AND hash=(SELECT MIN(hash) FROM logins_gone WHERE hash<>?)",
              ("a" * 64, "a" * 64))
        self.proves_nothing()

    def test_a_record_that_is_cut_proves_nothing_any_more(self):
        self.kept(5)
        self.assertGreaterEqual(hub.LOGINS_GONE_MOST, 50 * 365 * 5)
        words = hub.LOGIN_GONE_TRIGGER.replace(str(hub.LOGINS_GONE_MOST), "4")
        self.assertNotEqual(words, hub.LOGIN_GONE_TRIGGER)
        with patch.object(hub, "LOGINS_GONE_MOST", 4), patch.object(hub, "LOGIN_GONE_TRIGGER", words):
            self.assertEqual(hub.migrate(), [])
            self.kept(2)
            self.assertEqual(hub.q1("SELECT COUNT(*) n FROM logins_gone")["n"], 4)
            self.proves_nothing()
            self.assertEqual(hub.q1("SELECT COUNT(*) n FROM logins_gone")["n"], 4, "the record grew past its bound")
        self.proves_nothing()                   # and a higher bound of a later release does not fill the gap

    def test_a_record_that_a_login_left_without_proves_nothing_any_more(self):
        self.kept(5)
        hub.q("DROP TRIGGER login_gone_kept")
        self.proves_nothing()

    def test_a_record_that_cannot_be_read_moves_the_mark_and_stops_no_renewal(self):
        mark = self.kept(5)
        hub.q("ALTER TABLE logins_gone RENAME TO logins_gone_away")
        marks = {mark}
        for _ in range(3):
            self.renewed()
            self.assertEqual(len(self.rows_of(f"refresh-token-{self.now:04}")), 1)
            marks.add(self.mark())
        self.assertEqual(len(marks), 4)
        hub.q("ALTER TABLE logins_gone_away RENAME TO logins_gone")
        self.assertNotIn(self.kept(5), marks)
        self.assertEqual(self.cut(), [])

    def test_a_start_makes_the_trigger_of_the_record_again_and_only_with_its_table(self):
        def trigger():
            return [row["sql"] for row in hub.q("SELECT sql FROM sqlite_master WHERE name='login_gone_kept'")]
        hub.q("DROP TRIGGER login_gone_kept")
        hub.q("CREATE TRIGGER login_gone_kept AFTER DELETE ON secrets BEGIN SELECT 1; END")
        self.assertEqual(hub.migrate(), [])
        self.assertEqual(trigger(), [hub.LOGIN_GONE_TRIGGER])
        ran = []
        hub.DB.set_trace_callback(lambda sql: ran.append(sql) if "login_gone_kept" in sql else None)
        try:
            self.assertEqual(hub.migrate(), [])
        finally:
            hub.DB.set_trace_callback(None)
        self.assertEqual([sql for sql in ran if not sql.startswith("SELECT")], [])
        hub.q("DROP TABLE logins_gone")
        with patch.object(hub, "SCHEMA", hub.SCHEMA.replace("CREATE TABLE IF NOT EXISTS logins_gone(", "-- (")):
            hub.migrate()
        self.assertEqual(trigger(), [])
        hub.q("DELETE FROM secrets")            # a login can still leave

    def test_no_hash_of_the_record_is_in_an_answer_a_line_or_the_log(self):
        self.renewed(8)
        self.renew("refresh-token-0001")
        held = [text for row in hub.q("SELECT salt, hash FROM logins_gone UNION SELECT salt, hash FROM secrets")
                for text in (row["salt"], row["hash"])]
        self.assertGreater(len(held), 10)
        shown = json.dumps([self.state(), self.state("?view=mobile&since=0"), self.line(),
                            [row["what"] for row in hub.q("SELECT what FROM log")]])
        for text in held:
            self.assertFalse(text in shown, "a salt or a hash of a login is shown")


class Scale(CursorFixture):
    """R24's hot reads (its audit of 3 December 2026). Each delta read, each 5-second pass of the timers and each read of
    a snapshot read every row of a part of the fleet's history: each frame of a goal read every session record of every
    task, each delta read every usage-limit hold twice for each task that it changed, each phone frame counted every
    message and every report, and the timers read every event of the manager and every outcome. Here they take at most
    1.5 times the SQLite steps at 25,000 tasks as at 250 (each one measured the same steps at both sizes), as do the
    writes whose triggers keep what they read now, and the plan of none reads a table of the history whole. SQLite's
    own count of its steps holds on any machine; the plan holds for a COUNT(*), which reads every row in one step. The
    hold that ends is the manager's, whose holds grow with the history: the end of a hold of an agent with no other
    hold hid a read of each hold of the agent (R24's validation, 3 December 2026)."""
    GROWTH = 1.5
    SIZES = (250, 25_000)
    # A read whose steps still grow, and what grows in it, which R24's piece B of the hot reads makes bounded: its
    # plan is checked as each other's.
    GROWS = {'task delta, window': "older_head's sum of the counts of the blocks of older tasks (one for 100 tasks)",
             "timers: an agent's newest limit end": "limit_ended's read of every hold of the agent that ended "
                                                    "(agent_limit_agent), for each agent of chat_late_sweep and in "
                                                    "manager_flag_update's untaken branch"}

    def fleet(self, n):
        """hub.DB from now on: the records of a fleet with fleet_history(n), as an older release left them. Its rows
        came before the triggers of the journal, so the start fills what those keep, from the rows."""
        self.end = hub.now()
        path = f'{self.tmp.name}/fleet-{n}.db'
        db = quick(sqlite3.connect(path, check_same_thread=False))
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript(hub.SCHEMA)
        hub.DB, hub.TEAM = db, copy.deepcopy(SCALE_TEAM)
        self.assertEqual(hub.migrate(), [])
        db.commit()
        older = sqlite3.connect(path)       # no trigger of this hub's connection runs on the history
        try:
            with older:
                for (name,) in older.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND "
                                             "name GLOB 'cursor_*'").fetchall():
                    older.execute(f'DROP TRIGGER "{name}"')
                for table in ('state_counts', 'goal_token_sums', 'limit_ends'):
                    older.execute(f'DELETE FROM {table}')
                fleet_history(older, n, self.end)
        finally:
            older.close()
        self.assertEqual(hub.migrate(), [])
        hub.kv_set('db_id', 'test-generation')
        for name, (kept, live) in kept_values(db).items():
            self.assertEqual(kept, live, f'{name} of a database of before, at its first start')
        return db

    def reads(self, n):
        """{name: (a write before it, or None; the read)}: each read of a frame after its write, of a pass of the
        timers and of a part of a snapshot that R24 made bounded, and the writes whose triggers keep their values."""
        part, task, marks = n - 27, n, {}         # a task of goal 1's plan, and one that works
        owner = AGENTS[part % 4]

        def at():
            marks['seq'] = hub.cursor_seq()

        def delta(row=None, **shape):
            def read():
                return hub.cursor_delta(dict(shape, since=str(marks['seq']), db='test-generation'))

            def check(answer):          # (after the count of its steps)
                self.assertIsNotNone(answer, 'a delta became a snapshot')
                self.assertFalse(answer['reset'])
                if row:
                    self.assertIn(row, [(item['kind'], item['key']) for item in answer['changes']])
                else:       # the phone's counts, which its frame of a message carries
                    self.assertEqual(answer['mobile_counts']['messages'],
                                     hub.DB.execute("SELECT COUNT(*) FROM ui_requests").fetchone()[0])
            read.check = check
            return read

        def reading():
            at()
            hub.q("UPDATE session_tokens SET total=total+1, reported=? WHERE agent=? AND session_id=?",
                  (hub.now(), owner, f's-{part}'))

        def renamed():
            at()
            hub.q("UPDATE tasks SET title=? WHERE id=?", (f'Task {task} at {hub.now()}', task))

        def message():
            marks['message'] = marks.get('message', 0) + 1
            with hub.transaction():
                event = hub.DB.execute("INSERT INTO events(agent,kind,text,created,extra) "
                                       "VALUES('manager','say','Ready to check',?,'{}')", (hub.now(),)).lastrowid
                hub.DB.execute("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
                               "VALUES(?,'message','Ready to check',?,?,'mac-app','manager')",
                               (f'scale-{marks["message"]}', event, hub.now()))

        def messaged():
            at()
            message()

        def hold():
            marks['hold'] = hub.ins("INSERT INTO agent_limits(agent,since,until,reset_known,route) "
                                    "VALUES('manager',?,?,1,'primary')", (self.end, self.end + 60))
        window, t0 = dict(tasks='window', rest='window'), self.end
        return {
            'goal delta': (reading, delta(('goals', '1'), **window)),
            'task delta': (renamed, delta(('tasks', str(task)))),
            'task delta, window': (renamed, delta(('tasks', str(task)), **window)),
            'task delta, phone': (renamed, delta(('tasks', str(task)), view='mobile')),
            'message delta, phone': (messaged, delta(view='mobile')),
            'timers: manager flag': (None, lambda: hub.manager_flag_update(t0)),
            'timers: unknown sends': (None, lambda: hub.w1_sent_sweep(t0)),
            'timers: limit ends': (None, lambda: hub.end_limits(t0)),
            "timers: an agent's newest limit end": (None, lambda: hub.limit_ended('manager')),
            'snapshot: turns': (None, hub.task_turns),
            'snapshot: limits': (None, lambda: hub.limit_reads(hub.q)),
            'snapshot: goal tokens': (None, hub.all_goal_tokens),
            'phone snapshot: counts': (None, hub.row_counts),
            'write: token reading': (None, lambda: hub.q(
                "UPDATE session_tokens SET total=total+1, reported=? WHERE agent=? AND session_id=?",
                (hub.now(), owner, f's-{part}'))),
            'write: session record': (None, lambda: hub.q(
                "INSERT INTO thread_events(task,attempt,session,seq,type,data,created) "
                "SELECT ?,1,'s',1+COUNT(*),'session',?,? FROM thread_events WHERE task=?",
                (part, json.dumps({'session_id': f's-{part}'}), hub.now(), part))),
            'write: message': (None, message),
            'write: report': (None, lambda: hub.q("INSERT INTO owner_reports(text,about,created,agent) "
                                                  "VALUES('Checked','Task',?,'nova')", (hub.now(),))),
            'write: hold ends': (hold, lambda: hub.q("UPDATE agent_limits SET ended=?, resumed=? WHERE id=?",
                                                     (self.end, self.end, marks['hold'])))}

    def test_the_reads_of_frames_timers_and_snapshots_take_the_same_steps_at_25000_tasks_as_at_250(self):
        self.addCleanup(hub.DB.close)       # the fixture's own records (OwnerAPI)
        steps, ran, names = {}, {}, []
        for n in self.SIZES:
            self.fleet(n)
            for name, (write, read) in self.reads(n).items():
                names += [] if name in names else [name]
                for turn in ('first', 'measured'):      # the first fills what a process reads once
                    if write:
                        write()
                    answer, steps[name, n], ran[name] = counted(read)
                    if hasattr(read, 'check'):
                        read.check(answer)
        small, large = self.SIZES
        for name in names:
            with self.subTest(read=name):
                if name not in self.GROWS:
                    self.assertLessEqual(steps[name, large], self.GROWTH * steps[name, small],
                                         f'{steps[name, small]} SQLite steps at {small} tasks, {steps[name, large]} '
                                         f'at {large}')
                for sql, args in ran[name]:
                    if sql.lstrip().split(None, 1)[0].upper() in ('SELECT', 'WITH', 'INSERT', 'UPDATE', 'DELETE'):
                        query_plans.assert_no_scan(self, hub.DB, sql, args, tables=HISTORY, bounded=BOUNDED)
        for name, (kept, live) in kept_values(hub.DB).items():
            self.assertEqual(kept, live, f'{name} after the writes')
        self.message_and_task_on_the_wire()

    def message_and_task_on_the_wire(self):
        """A message and a task's change reach each shape of client in a small answer, at 25,000 tasks."""
        head = self.state('?tasks=window&rest=window&since=0')
        self.insert_message()
        hub.q("UPDATE tasks SET state='queued' WHERE id=?", (self.SIZES[-1],))
        for extra in ('', '&tasks=window&rest=window', '&view=mobile'):
            with self.subTest(query=extra or 'owner'):
                connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
                try:
                    connection.request('GET', f'/ui/state?since={head["seq"]}&db={head["db"]}{extra}',
                                       headers={'Accept-Encoding': 'identity'})
                    with connection.getresponse() as response:
                        body = response.read()
                        self.assertEqual(response.status, 200)
                        self.assertIn(response.getheader('Content-Encoding'), (None, 'identity'))
                        wire = len(body) + len(f'HTTP/1.1 {response.status} {response.reason}\r\n') + 2 + sum(
                            len(k) + len(v) + 4 for k, v in response.getheaders())
                finally:
                    connection.close()
                delta = json.loads(body)
                self.assertFalse(delta['reset'])
                values = {(item['kind'], item['key']): item['value'] for item in delta['changes']}
                self.assertEqual(values['tasks', str(self.SIZES[-1])]['state'], 'queued')
                self.assertEqual(values['messages', 'new-message']['text'], 'Ready to check')
                self.assertLess(wire, 4096)
