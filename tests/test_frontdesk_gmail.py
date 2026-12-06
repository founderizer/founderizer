"""Wave 5B: Front-desk Shell-off thread-scoped Gmail tools & default-enabled inbound email triggers.

Verifies:
- checks.reads defaults to True and frontdesk_gmail is advertised in UI_FEATURES.
- Shell-off tasks woken by gmail_label read checks receive gmail_read_thread / gmail_reply_in_thread; non-email tasks
  and Shell-on sessions do not.
- gmail_read_thread reads strictly the waking thread_id and refuses foreign thread IDs.
- gmail_reply_in_thread locks recipients to the waking thread's sender, rejects extra recipient fields, enforces
  RFC 3834 auto-responder loop brakes, stamps Auto-Submitted: auto-replied, and is idempotent on request_id.
"""
import base64
import json
import unittest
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


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    suite.addTests(FrontDeskGmailTests(name) for name in FrontDeskGmailTests.__dict__ if name.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
