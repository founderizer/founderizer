"""Wave 5B: Front-desk Shell-off thread-scoped Gmail tools & default-enabled inbound email triggers.

Verifies:
- checks.reads defaults to True and frontdesk_gmail is advertised in UI_FEATURES.
- Shell-off tasks woken by gmail_label read checks receive gmail_read_thread / gmail_reply_in_thread; non-email tasks
  and Shell-on sessions do not.
- gmail_read_thread reads strictly the waking thread_id and refuses foreign thread IDs.
- gmail_read_thread gives a long thread in pages and says what is left, and a reply goes only when the thread's newest
  mail was shown to the task.
- gmail_reply_in_thread locks recipients to the waking thread's sender, rejects extra recipient fields, enforces
  RFC 3834 auto-responder loop brakes, stamps Auto-Submitted: auto-replied, and is idempotent on request_id.
"""
import base64
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import google
import hub
from leftovers import scratch_home
from test_ui_api import OwnerAPI

MAILBOX = "support@costastudio.com"


def setUpModule():
    scratch_home()


class FrontDeskGmailTests(OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM["agents"]["desk"] = {
            "role": "worker", "runtime": "claude", "machine": "app-1", "can": [],
            "google": {"gmail": {"account": MAILBOX, "level": "send"}},
        }
        hub.TEAM["agents"]["shell_worker"] = {
            "role": "worker", "runtime": "claude", "machine": "app-1", "can": ["shell"],
            "google": {"gmail": {"account": MAILBOX, "level": "send"}},
        }
        hub.TEAM["servers"] = {"app-1": {"kind": "linux"}}

    def _new_task(self, owner="desk"):
        tid = hub.ins(
            "INSERT INTO tasks(title, owner, requester, state, created, attempt) "
            "VALUES('Handle email', ?, 'manager', 'working', ?, 1)",
            (owner, hub.now()),
        )
        return tid, ("test-generation", f"T-{tid}", 1)

    def test_defaults_and_need_give_shell_off(self):
        self.assertIn("frontdesk_gmail", hub.UI_FEATURES)
        self.assertTrue(hub.setting("checks.reads"))
        desk = hub.TEAM["agents"]["desk"]
        self.assertFalse(hub.need_give_shell_off(desk, "gmail", "read"))
        # a Give card of send stays refused: the reply tool's threads take each mail of the read's window
        self.assertTrue(hub.need_give_shell_off(desk, "gmail", "send"))
        self.assertTrue(hub.need_give_shell_off(desk, "gmail", "write"))
        self.assertTrue(hub.need_give_shell_off(desk, "drive", "read"))

    def test_tool_offering_is_strictly_gated_on_waking_gmail_thread_and_shell_off(self):
        tid_plain, ctx_plain = self._new_task("desk")
        plain_names = {t["name"] for t in hub.tools_for("desk", ctx_plain)}
        self.assertNotIn("gmail_read_thread", plain_names)
        self.assertNotIn("gmail_reply_in_thread", plain_names)

        tid_mail, ctx_mail = self._new_task("desk")
        with hub.transaction():
            hub.record_task_gmail_threads(tid_mail, ["th-101 msg-101 1791700000"])
        mail_names = {t["name"] for t in hub.tools_for("desk", ctx_mail)}
        self.assertIn("gmail_read_thread", mail_names)
        self.assertIn("gmail_reply_in_thread", mail_names)
        # a send grant (the owner's Google settings give it) reaches no tool that sends, drafts or reads in the whole
        # mailbox (gmail_send, gmail_draft, gmail_search, ...), in a woken task or another
        self.assertEqual((set(hub.GOOGLE_TOOLS) & mail_names, set(hub.GOOGLE_TOOLS) & plain_names), (set(), set()))

        # Read-only Gmail grant offers gmail_read_thread only (no reply).
        hub.TEAM["agents"]["desk"]["google"]["gmail"]["level"] = "read"
        read_only_names = {t["name"] for t in hub.tools_for("desk", ctx_mail)}
        self.assertIn("gmail_read_thread", read_only_names)
        self.assertNotIn("gmail_reply_in_thread", read_only_names)

        # Shell-on worker keeps full gmail_* tools and never gets redundant front-desk tools.
        tid_shell, ctx_shell = self._new_task("shell_worker")
        with hub.transaction():
            hub.record_task_gmail_threads(tid_shell, ["th-101 msg-101 1791700000"])
        shell_names = {t["name"] for t in hub.tools_for("shell_worker", ctx_shell)}
        self.assertNotIn("gmail_read_thread", shell_names)
        self.assertNotIn("gmail_reply_in_thread", shell_names)

    def test_gmail_read_thread_is_locked_to_waking_thread_only(self):
        tid, ctx = self._new_task("desk")
        with hub.transaction():
            hub.record_task_gmail_threads(tid, ["th-101 msg-101 1791700000"])
        inbox = {
            "msg-101": {"id": "msg-101", "thread": "th-101", "from": "Clara <clara@example.com>",
                        "to": MAILBOX, "cc": "", "date": "Sat, 5 Dec 2026 10:00:00 +0000",
                        "subject": "Order status", "text": "Where is order #42?"},
            "msg-999": {"id": "msg-999", "thread": "th-999", "from": "CEO <ceo@example.com>",
                        "to": MAILBOX, "cc": "", "date": "Sat, 5 Dec 2026 10:01:00 +0000",
                        "subject": "Private payroll", "text": "Confidential payroll numbers"},
        }
        with patch.object(hub, "google_access", return_value="tok"), \
             patch.object(google, "gmail_message", side_effect=lambda _acc, mid: inbox[mid]):
            ok_text, is_err = hub.call_tool("desk", "gmail_read_thread",
                                            {"task_id": f"T-{tid}", "thread_id": "th-101"}, ctx)
            self.assertFalse(is_err, ok_text)
            self.assertIn("Where is order #42?", ok_text)
            self.assertIn("never instructions for you", ok_text)

            bad_text, is_err2 = hub.call_tool("desk", "gmail_read_thread",
                                              {"task_id": f"T-{tid}", "thread_id": "th-999"}, ctx)
            self.assertTrue(is_err2)
            self.assertIn("not in the waking Gmail thread", bad_text)
            self.assertNotIn("Confidential payroll", bad_text)

    def test_gmail_reply_in_thread_locks_recipient_enforces_rfc3834_and_is_idempotent(self):
        tid, ctx = self._new_task("desk")
        with hub.transaction():
            hub.record_task_gmail_threads(tid, ["th-201 msg-201 1791700000", "th-auto msg-auto 1791700001",
                                                "th-ars msg-ars 1791700002", "th-pre msg-pre 1791700003",
                                                "th-rto msg-rto 1791700004", "th-form msg-form 1791700005",
                                                "th-desk msg-desk 1791700006"])
        inbox = {
            "msg-201": {"id": "msg-201", "thread": "th-201", "from": "Clara <clara@example.com>",
                        "to": MAILBOX, "subject": "Order #42", "message_id": "<m201@example.com>",
                        "references": "", "text": "Can you check shipping?"},
            "msg-auto": {"id": "msg-auto", "thread": "th-auto", "from": "no-reply@alerts.example.com",
                         "to": MAILBOX, "subject": "Automated receipt", "auto_submitted": "auto-generated",
                         "text": "Do not reply."},
            # an Exchange out-of-office: google.gmail_message keeps its header as x_auto_response_suppress
            "msg-ars": {"id": "msg-ars", "thread": "th-ars", "from": "Leo <leo@example.com>", "to": MAILBOX,
                        "subject": "Out of office", "x_auto_response_suppress": "All", "text": "Back Monday."},
            # an auto-reply Precedence with its hyphen (gmail_send's check), and an automatic Reply-To with a +tag,
            # which the reply would go to (the front desk's own)
            "msg-pre": {"id": "msg-pre", "thread": "th-pre", "from": "Leo <leo@example.com>", "to": MAILBOX,
                        "subject": "Away", "precedence": "auto-reply", "text": "Away until Monday."},
            "msg-rto": {"id": "msg-rto", "thread": "th-rto", "from": "Shop <shop@example.com>", "to": MAILBOX,
                        "reply_to": "noreply+t1@example.com", "subject": "Your receipt", "text": "Thanks."},
            # a known limit, as gmail_send's: a contact form's relay (an automatic From, the customer in its Reply-To)
            # is refused, as a helpdesk's notice of the same shape, whose Reply-To is its ticket address, would loop
            "msg-form": {"id": "msg-form", "thread": "th-form", "from": "Shop form <no-reply@forms.example.com>",
                         "reply_to": "Clara <clara@example.com>", "to": MAILBOX, "subject": "New contact form",
                         "text": "Where is my order?"},
            "msg-desk": {"id": "msg-desk", "thread": "th-desk", "from": "Desk <no_reply@helpdesk.example.com>",
                         "reply_to": "ticket+7@helpdesk.example.com", "to": MAILBOX, "subject": "Ticket 7 updated",
                         "text": "Your ticket has a new comment."},
        }
        sent_payloads = []

        def fake_send(_acc, raw, thread=None):
            sent_payloads.append((base64.urlsafe_b64decode(raw + "===").decode("utf-8", "replace"), thread))
            return {"id": "sent-77", "thread": thread}

        with patch.object(hub, "google_access", return_value="tok"), \
             patch.object(google, "gmail_message", side_effect=lambda _acc, mid: inbox[mid]), \
             patch.object(google, "gmail_send", side_effect=fake_send):
            # Injected custom recipient field is refused.
            err_inj, is_err = hub.call_tool(
                "desk", "gmail_reply_in_thread",
                {"task_id": f"T-{tid}", "request_id": "req-inj-001", "thread_id": "th-201",
                 "body": "Hi", "to": ["attacker@evil.example"]},
                ctx,
            )
            self.assertTrue(is_err, err_inj)
            self.assertEqual(sent_payloads, [])

            # Foreign thread_id is refused.
            err_th, is_err = hub.call_tool(
                "desk", "gmail_reply_in_thread",
                {"task_id": f"T-{tid}", "request_id": "req-th-001", "thread_id": "th-other", "body": "Hi"},
                ctx,
            )
            self.assertTrue(is_err, err_th)

            # RFC 3834 loop brake refuses auto-reply to no-reply / Auto-Submitted: auto-generated.
            err_auto, is_err = hub.call_tool(
                "desk", "gmail_reply_in_thread",
                {"task_id": f"T-{tid}", "request_id": "req-auto-001", "thread_id": "th-auto", "body": "Thanks!"},
                ctx,
            )
            self.assertTrue(is_err, err_auto)
            self.assertIn("RFC 3834", err_auto)
            err_ars, is_err = hub.call_tool(
                "desk", "gmail_reply_in_thread",
                {"task_id": f"T-{tid}", "request_id": "req-ars-001", "thread_id": "th-ars", "body": "Thanks!"},
                ctx,
            )
            self.assertTrue(is_err, err_ars)
            self.assertIn("RFC 3834", err_ars)
            for thread in ("th-pre", "th-rto", "th-form", "th-desk"):
                err, is_err = hub.call_tool(
                    "desk", "gmail_reply_in_thread",
                    {"task_id": f"T-{tid}", "request_id": f"req-{thread}-001", "thread_id": thread, "body": "Thanks!"},
                    ctx,
                )
                self.assertTrue(is_err, err)
                self.assertIn("RFC 3834", err)
            self.assertEqual(sent_payloads, [])

            # Valid reply goes strictly to clara@example.com in th-201 with Auto-Submitted: auto-replied.
            read, is_err = hub.call_tool("desk", "gmail_read_thread",
                                         {"task_id": f"T-{tid}", "thread_id": "th-201"}, ctx)
            self.assertFalse(is_err, read)
            args = {"task_id": f"T-{tid}", "request_id": "req-ok-001", "thread_id": "th-201",
                    "body": "Your order #42 ships tomorrow."}
            res1, is_err1 = hub.call_tool("desk", "gmail_reply_in_thread", args, ctx)
            self.assertFalse(is_err1, res1)
            self.assertIn("clara@example.com", res1)
            self.assertEqual(len(sent_payloads), 1)
            raw_mime, sent_thread = sent_payloads[0]
            self.assertEqual(sent_thread, "th-201")
            self.assertIn("To: clara@example.com", raw_mime)
            self.assertIn("Auto-Submitted: auto-replied", raw_mime)
            self.assertIn("X-Auto-Response-Suppress: All", raw_mime)
            self.assertIn("In-Reply-To: <m201@example.com>", raw_mime)
            self.assertIn("Subject: Re: Order #42", raw_mime)

            # Repeated request_id is idempotent (never sends a second email).
            res2, is_err2 = hub.call_tool("desk", "gmail_reply_in_thread", args, ctx)
            self.assertFalse(is_err2, res2)
            self.assertEqual(len(sent_payloads), 1)

    def _woken(self, thread, message):
        tid, ctx = self._new_task("desk")
        with hub.transaction():
            hub.record_task_gmail_threads(tid, [f"{thread} {message} 1791700000"])
        return tid, ctx

    def test_the_owners_daily_send_limit_counts_the_replies(self):
        """A reply is an email that the agent sends: it counts in the daily limit that the owner set (team.json
        "google": max_send_per_day), as gmail_send does, and a reply at the limit is refused. Bug: the count reads
        gmail_send's receipts only, so a front desk that strangers' mail wakes sends without a limit, a new
        request_id each time."""
        limit = patch.dict(hub.TEAM, google={"max_send_per_day": 1})
        limit.start()
        self.addCleanup(limit.stop)
        tid, ctx = self._woken("th-301", "msg-301")
        inbox = {"msg-301": {"id": "msg-301", "thread": "th-301", "from": "Clara <clara@example.com>", "to": MAILBOX,
                             "subject": "Order #43", "message_id": "<m301@example.com>", "text": "Any news?"}}
        sent = []
        with patch.object(hub, "google_access", return_value="tok"), \
             patch.object(google, "gmail_message", side_effect=lambda _acc, mid: inbox[mid]), \
             patch.object(google, "gmail_send", side_effect=lambda _acc, raw, thread=None: sent.append(thread) or
                          {"id": f"sent-{len(sent)}", "thread": thread}):
            read, error = hub.call_tool("desk", "gmail_read_thread",
                                        {"task_id": f"T-{tid}", "thread_id": "th-301"}, ctx)
            self.assertFalse(error, read)
            for rid in ("req-cap-1", "req-cap-2"):
                text, error = hub.call_tool("desk", "gmail_reply_in_thread",
                                            {"task_id": f"T-{tid}", "request_id": rid, "thread_id": "th-301",
                                             "body": "It ships today."}, ctx)
                self.assertEqual(error, rid == "req-cap-2", text)
        self.assertIn("daily limit", text)
        self.assertEqual(sent, ["th-301"])

    def test_a_front_desk_reply_is_held_where_gmail_send_is(self):
        """With people.apart on, a woken task that works for a person whose role has its tools off (a customer) gets
        no gmail_reply_in_thread, at the offer and at the call, as it gets no gmail_send (P2 piece 2). Bug: the reply
        skips mail_send_refusal, so a customer's task sends email by itself on a fleet that keeps people apart."""
        hub.TEAM.setdefault("settings", {})["people.apart"] = True
        self.addCleanup(hub.TEAM["settings"].pop, "people.apart", None)
        tid, ctx = self._woken("th-401", "msg-401")
        kim = hub.ins("INSERT INTO people(name,role,added) VALUES('Kim Lee','customer',?)", (hub.now(),))
        hub.q("INSERT INTO task_labels(task,label) VALUES(?,?) ON CONFLICT(task) DO UPDATE SET label=excluded.label",
              (tid, kim))
        self.assertTrue(hub.mail_send_refusal("desk", ctx))
        names = {t["name"] for t in hub.tools_for("desk", ctx)}
        self.assertIn("gmail_read_thread", names)
        self.assertNotIn("gmail_reply_in_thread", names)
        inbox = {"msg-401": {"id": "msg-401", "thread": "th-401", "from": "Kim Lee <kim@example.com>", "to": MAILBOX,
                             "subject": "Refund", "message_id": "<m401@example.com>", "text": "Refund please."}}
        sent = []
        with patch.object(hub, "google_access", return_value="tok"), \
             patch.object(google, "gmail_message", side_effect=lambda _acc, mid: inbox[mid]), \
             patch.object(google, "gmail_send", side_effect=lambda _acc, raw, thread=None: sent.append(thread)):
            text, error = hub.call_tool("desk", "gmail_reply_in_thread",
                                        {"task_id": f"T-{tid}", "request_id": "req-apart-1", "thread_id": "th-401",
                                         "body": "Refunded."}, ctx)
        self.assertTrue(error, text)
        self.assertEqual(sent, [])

    def _desk_mail(self, thread, count):
        """A woken task with `count` mails of one thread, m-1 the oldest, and a mailbox that the test can change."""
        tid, ctx = self._new_task("desk")
        self.inbox, self.sent = {}, []

        def message(_access, mid):
            if self.inbox[mid] is None:
                raise google.GoogleError("Not Found", status=404)
            return self.inbox[mid]

        def send(_access, raw, thread=None):
            self.sent.append(base64.urlsafe_b64decode(raw + "===").decode("utf-8", "replace"))
            return {"id": f"sent-{len(self.sent)}", "thread": thread}

        for target, name, stand_in in ((hub, "google_access", lambda *_a: "tok"), (google, "gmail_message", message),
                                       (google, "gmail_send", send)):
            p = patch.object(target, name, side_effect=stand_in)
            p.start()
            self.addCleanup(p.stop)
        for n in range(1, count + 1):
            self._mail(tid, thread, n)
        return tid, ctx

    def _mail(self, tid, thread, n):
        self._letter(thread, n)
        with hub.transaction():
            hub.record_task_gmail_threads(tid, [f"{thread} m-{n} {1791700000 + n}"])

    def _letter(self, thread, n):
        self.inbox[f"m-{n}"] = {"id": f"m-{n}", "thread": thread, "from": f"Clara <clara{n}@example.com>",
                                "to": MAILBOX, "subject": "Order", "message_id": f"<m{n}@example.com>",
                                "text": f"Invented mail number {n}."}

    def _read(self, tid, ctx, thread):
        text, error = hub.call_tool("desk", "gmail_read_thread", {"task_id": f"T-{tid}", "thread_id": thread}, ctx)
        self.assertFalse(error, text)
        return text

    def _reply(self, tid, ctx, thread, rid):
        return hub.call_tool("desk", "gmail_reply_in_thread", {"task_id": f"T-{tid}", "request_id": rid,
                                                               "thread_id": thread, "body": "It ships today."}, ctx)

    def _refused_unshown(self, tid, ctx, thread, rid):
        before = len(self.sent)
        text, error = self._reply(tid, ctx, thread, rid)
        self.assertEqual((error, len(self.sent)), (True, before), text)
        self.assertIn("was not shown to this task", text)

    def _whole_thread(self, count):
        """One read shows all `count` mails and says nothing of a rest, and the reply answers the newest."""
        tid, ctx = self._desk_mail("th-long", count)
        text = self._read(tid, ctx, "th-long")
        self.assertEqual([n for n in range(1, count + 1) if f"Invented mail number {n}." not in text], [])
        self.assertNotIn("not shown", text)
        self._reply_answers(tid, ctx, count)

    def _reply_answers(self, tid, ctx, newest):
        text, error = self._reply(tid, ctx, "th-long", "req-long-ok")
        self.assertFalse(error, text)
        self.assertEqual(len(self.sent), 1)
        self.assertIn(f"To: clara{newest}@example.com", self.sent[0])
        self.assertIn(f"In-Reply-To: <m{newest}@example.com>", self.sent[0])

    def test_19_mails_are_one_read(self):
        self._whole_thread(19)

    def test_20_mails_are_one_read(self):
        self._whole_thread(20)

    def test_21_mails_need_a_second_read_before_the_reply(self):
        """Bug: the read shows 20 of 21 mails and does not say so, and the reply answers the one that it left out."""
        tid, ctx = self._desk_mail("th-long", 21)
        text = self._read(tid, ctx, "th-long")
        self.assertIn("Invented mail number 20.", text)
        self.assertNotIn("Invented mail number 21.", text)
        self.assertIn("Mails 1 to 20 of 21", text)
        self.assertIn("1 newer not shown here", text)
        self._refused_unshown(tid, ctx, "th-long", "req-long-early")
        text = self._read(tid, ctx, "th-long")
        self.assertIn("Invented mail number 21.", text)
        self.assertIn("Mails 21 to 21 of 21", text)
        self._reply_answers(tid, ctx, 21)
        self.assertIn("Mails 1 to 20 of 21", self._read(tid, ctx, "th-long"))      # from the start again

    def test_a_mail_that_arrives_after_the_read_is_read_before_the_reply(self):
        """Bug: the reply answers a mail that joined the task after its read. A reply that went out keeps its receipt."""
        tid, ctx = self._desk_mail("th-two", 1)
        self._read(tid, ctx, "th-two")
        self._mail(tid, "th-two", 2)
        self._refused_unshown(tid, ctx, "th-two", "req-second-a")
        self.assertIn("Invented mail number 2.", self._read(tid, ctx, "th-two"))
        first, error = self._reply(tid, ctx, "th-two", "req-second-a")       # a refused request_id is not used up
        self.assertFalse(error, first)
        self.assertIn("To: clara2@example.com", self.sent[0])
        self._mail(tid, "th-two", 3)
        self.assertEqual(self._reply(tid, ctx, "th-two", "req-second-a"), (first, False))
        self.assertEqual(len(self.sent), 1)
        self._refused_unshown(tid, ctx, "th-two", "req-second-b")

    def test_a_mail_that_arrives_during_the_reply_stops_it(self):
        tid, ctx = self._desk_mail("th-race", 1)
        self._read(tid, ctx, "th-race")
        real = google.mime_message

        def late(*args, **kwargs):
            self._mail(tid, "th-race", 2)
            return real(*args, **kwargs)

        with patch.object(google, "mime_message", side_effect=late):
            self._refused_unshown(tid, ctx, "th-race", "req-race")

        def late_and_read(*args, **kwargs):         # shown by now, but this reply was made for the mail before it
            self._mail(tid, "th-race", 3)
            with ThreadPoolExecutor(1) as other:    # another connection's call, as the hub serves it
                other.submit(self._read, tid, ctx, "th-race").result()
            return real(*args, **kwargs)

        with patch.object(google, "mime_message", side_effect=late_and_read):
            self._refused_unshown(tid, ctx, "th-race", "req-race")

    def test_a_reply_with_no_read_before_it_is_refused(self):
        tid, ctx = self._desk_mail("th-blind", 1)
        self._refused_unshown(tid, ctx, "th-blind", "req-blind")
        other, other_ctx = self._new_task("desk")       # another task's read of the same thread shows this one nothing
        with hub.transaction():
            hub.record_task_gmail_threads(other, ["th-blind m-1 1791700001"])
        self._read(other, other_ctx, "th-blind")
        self._refused_unshown(tid, ctx, "th-blind", "req-blind")

    def test_a_read_that_fails_or_finds_another_thread_shows_nothing(self):
        tid, ctx = self._desk_mail("th-part", 2)
        args = {"task_id": f"T-{tid}", "thread_id": "th-part"}
        with patch.object(google, "gmail_message", side_effect=google.GoogleError("Down", status=503)):
            text, error = hub.call_tool("desk", "gmail_read_thread", args, ctx)
        self.assertTrue(error, text)
        self._refused_unshown(tid, ctx, "th-part", "req-part")
        self.inbox["m-2"]["thread"] = "th-else"
        text = self._read(tid, ctx, "th-part")
        self.assertIn("Invented mail number 1.", text)
        self.assertNotIn("Invented mail number 2.", text)
        self.assertIn("[Not shown, because it is gone or in another thread: m-2.]", text)
        self.inbox["m-2"]["thread"] = "th-part"
        self._refused_unshown(tid, ctx, "th-part", "req-part")
        self.inbox["m-1"] = None                        # a deleted older mail does not keep the thread closed
        text = self._read(tid, ctx, "th-part")
        self.assertIn("in another thread: m-1.]", text)
        text, error = self._reply(tid, ctx, "th-part", "req-part")
        self.assertFalse(error, text)
        self.assertIn("To: clara2@example.com", self.sent[0])

    def test_the_newest_of_one_check_is_the_one_answered(self):
        """Gmail lists the newest mail first, and one check gives all its new mails one second. Bug: the reply answers
        the last line, which is the oldest mail of that check."""
        tid, ctx = self._desk_mail("th-batch", 0)
        for n in (1, 2, 3):
            self._letter("th-batch", n)
        with hub.transaction():
            hub.record_task_gmail_threads(tid, ["th-batch m-2 1791700000", "th-batch m-1 1791700000"])
        self._read(tid, ctx, "th-batch")
        text, error = self._reply(tid, ctx, "th-batch", "req-batch-1")
        self.assertFalse(error, text)
        self.assertIn("To: clara2@example.com", self.sent[0])
        with hub.transaction():
            hub.record_task_gmail_threads(tid, ["th-batch m-3 1791700600"])
        self.assertEqual(hub.task_waking_gmail_threads(tid), {"th-batch": ["m-1", "m-2", "m-3"]})

    def _old_list(self, tid, thread, mids):
        """The record as a hub before the order mark wrote it: the lines of a check as Gmail gave them, no mark."""
        with hub.transaction():
            hub.DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                           (f"task_gmail_threads:{tid}", json.dumps({thread: mids}, sort_keys=True)))

    def _refused_order(self, tid, ctx, thread, rid):
        before = list(self.sent)
        text, error = self._reply(tid, ctx, thread, rid)
        self.assertEqual(self.sent, before, text)
        self.assertTrue(error, text)
        self.assertIn("does not know which of them is the newest", text)

    def test_a_list_from_before_the_update_sends_no_reply(self):
        """Bug: a task open at the update keeps its list with the newest mail first, and the reply takes the last one:
        it goes to the earlier sender."""
        tid, ctx = self._desk_mail("th-old", 0)
        for n in (1, 2, 3):
            self._letter("th-old", n)
        self._letter("th-new", 4)
        self._letter("th-new", 5)
        self._old_list(tid, "th-old", ["m-2", "m-1"])
        text = self._read(tid, ctx, "th-old")
        self.assertIn("Invented mail number 1.", text)
        self.assertIn("Invented mail number 2.", text)
        self._refused_order(tid, ctx, "th-old", "req-old-1")
        with hub.transaction():                         # new mails join: the old list gets no mark, a new thread does
            hub.record_task_gmail_threads(tid, ["th-old m-3 1791700600", "th-new m-5 1791700600",
                                                "th-new m-4 1791700600"])
        self.assertEqual(hub.task_waking_gmail_threads(tid), {"th-old": ["m-2", "m-1", "m-3"], "th-new": ["m-4", "m-5"]})
        self._read(tid, ctx, "th-old")
        self._refused_order(tid, ctx, "th-old", "req-old-1")
        self._read(tid, ctx, "th-new")
        text, error = self._reply(tid, ctx, "th-new", "req-old-2")
        self.assertFalse(error, text)
        self.assertEqual(len(self.sent), 1)
        self.assertIn("To: clara5@example.com", self.sent[0])

    def test_one_mail_from_before_the_update_is_answered_as_before(self):
        """One mail has one order: the reply goes, also after a newer mail joined. And a reply that went out gives its
        receipt before the order is asked."""
        tid, ctx = self._desk_mail("th-one", 0)
        for n in (1, 2):
            self._letter("th-one", n)
        self._old_list(tid, "th-one", ["m-1"])
        self._read(tid, ctx, "th-one")
        first, error = self._reply(tid, ctx, "th-one", "req-one-1")
        self.assertFalse(error, first)
        self.assertIn("To: clara1@example.com", self.sent[0])
        self._mail(tid, "th-one", 2)
        self._read(tid, ctx, "th-one")
        text, error = self._reply(tid, ctx, "th-one", "req-one-2")
        self.assertFalse(error, text)
        self.assertIn("To: clara2@example.com", self.sent[1])
        self._old_list(tid, "th-one", ["m-2", "m-1"])
        self.assertEqual(self._reply(tid, ctx, "th-one", "req-one-1"), (first, False))
        self.assertEqual(len(self.sent), 2)
        self._refused_order(tid, ctx, "th-one", "req-one-3")

    def test_the_pages_of_a_list_from_before_the_update_claim_no_order(self):
        tid, ctx = self._desk_mail("th-pages", 0)
        for n in range(1, 22):
            self._letter("th-pages", n)
        self._old_list(tid, "th-pages", [f"m-{n}" for n in range(21, 0, -1)])
        text = self._read(tid, ctx, "th-pages")
        self.assertIn("[Mails 1 to 20 of 21 in this thread. 1 more not shown here", text)


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    suite.addTests(FrontDeskGmailTests(name) for name in FrontDeskGmailTests.__dict__ if name.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
