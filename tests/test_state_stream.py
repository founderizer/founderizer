"""Owner-state cursor sync. All HTTP connections use the fixture hub on loopback."""
import contextlib
import hashlib
import http.client
import json
import sqlite3
import statistics
import threading
import time
import unittest
from unittest.mock import patch

import hub
from test_ui_api import OwnerAPI, quick


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(cls(name) for cls in (CursorReads, Scale) for name in cls.__dict__
                              if name.startswith('test_'))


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
        with patch.object(hub, 'STREAM_HEARTBEAT', 30), self.stream(delta['seq']) as response:
            with hub.LOCK, hub.area('quiet'):
                hub.q("UPDATE agents SET last_seen=last_seen-60 WHERE name='nova'")    # a check-in after a minute
            with hub.LOCK:
                hub.touch('nova')
            time.sleep(4 * hub.WAIT_GATHER)
            hub.q("UPDATE tasks SET title='Inbox checked' WHERE id=?", (tid,))
            frame = self.frame(response)
            self.assertEqual(frame['since'], delta['seq'], 'a check-in sent a frame of its own')
            self.assertIn('Inbox checked', [item['value']['title'] for item in frame['changes'] if item['kind'] == 'tasks'])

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


class Scale(CursorFixture):
    def connect(self):
        # An existing fleet upgrades in place. Seed its historical data before installing the new triggers.
        hub.DB = quick(sqlite3.connect(self.path, check_same_thread=False))
        hub.DB.row_factory = sqlite3.Row
        hub.DB.executescript(hub.SCHEMA)
        start = time.perf_counter()
        with hub.DB:
            hub.DB.executemany("INSERT INTO tasks(id,title,owner,requester,state,created) "
                               "VALUES(?, 'Review', 'manager', 'owner', 'completed', 1)",
                               ((n,) for n in range(1, 25_001)))
            hub.DB.executemany("INSERT INTO events(id,agent,kind,text,created,extra,read_at) "
                               "VALUES(?, 'manager','say','Ready', 1,'{}',2)", ((n,) for n in range(1, 50_001)))
            hub.DB.executemany("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
                               "VALUES(?, 'message','Ready', ?,1,'mac-app','manager')",
                               ((f'message-{n}', n) for n in range(1, 50_001)))
            hub.DB.executemany("INSERT INTO owner_reports(id,text,about,created,agent) "
                               "VALUES(?,'Checked','Review',1,'manager')", ((n,) for n in range(1, 50_001)))
        self.seed_seconds = time.perf_counter() - start
        self.assertEqual(hub.migrate(), [])

    def test_one_message_and_one_task_update_use_a_small_indexed_delta(self):
        self.assertLess(self.seed_seconds, 2, 'seed 25,000 tasks and 100,000 chat/report rows')
        self.assertEqual([hub.DB.execute(f'SELECT count(*) FROM {table}').fetchone()[0]
                          for table in ('tasks', 'ui_requests', 'owner_reports')], [25_000, 50_000, 50_000])
        # Avoid serializing 125,000 rows as a prerequisite to the steady-state measurement.
        hub.q("UPDATE tasks SET state='queued' WHERE id=12345")
        head = self.state('?tasks=window&rest=window&since=0')
        seq = head['seq']
        self.insert_message()
        hub.q("UPDATE tasks SET state='working' WHERE id=12345")
        path = f'/ui/state?since={seq}&db={head["db"]}'
        for extra in ('', '&tasks=window&rest=window', '&view=mobile'):
            with self.subTest(query=extra or 'owner'):
                self.measure_delta(path + extra, seq)

    def measure_delta(self, path, seq):
        elapsed, instruction_counts = [], []
        real_delta = hub.cursor_delta

        def timed_read(*args, **kwargs):
            # The fixture has a single SQLite connection. A scan can be fast in memory and still grow
            # linearly on the real fleet. Count VM instructions during the same production read.
            groups = 0

            def executed():
                nonlocal groups
                groups += 1
                return 0

            hub.DB.set_progress_handler(executed, 1000)
            try:
                begin = time.perf_counter_ns()
                answer = real_delta(*args, **kwargs)
                elapsed.append((time.perf_counter_ns() - begin) / 1e6)
                instruction_counts.append(groups * 1000)
                return answer
            finally:
                hub.DB.set_progress_handler(None, 0)

        with patch.object(hub, 'cursor_delta', timed_read):
            for _ in range(5):
                connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
                try:
                    connection.request('GET', path, headers={'Accept-Encoding': 'identity'})
                    with connection.getresponse() as response:
                        body = response.read()
                        self.assertEqual(response.status, 200)
                        self.assertIn(response.getheader('Content-Encoding'), (None, 'identity'))
                        status_line = f'HTTP/1.1 {response.status} {response.reason}\r\n'
                        wire_bytes = len(body) + len(status_line) + 2 + sum(len(k) + len(v) + 4
                                                                          for k, v in response.getheaders())
                finally:
                    connection.close()
                delta = json.loads(body)
                self.assertFalse(delta['reset'])
                values = {(item['kind'], item['key']): item['value'] for item in delta['changes']}
                self.assertEqual(values['tasks', '12345']['state'], 'working')
                self.assertEqual(values['messages', 'new-message']['text'], 'Ready to check')
                self.assertEqual(delta['since'], seq)
                self.assertGreater(delta['seq'], seq)
        self.assertEqual(len(elapsed), 5)
        query_ms = statistics.median(elapsed)
        print(f'R24 {path}: seed {self.seed_seconds:.3f}s, {wire_bytes} bytes, median {query_ms:.3f}ms', flush=True)
        self.assertLess(wire_bytes, 4096)
        self.assertLess(max(instruction_counts), 25_000, 'cursor query scanned the fleet history')
        self.assertLess(query_ms, 5, elapsed)
