"""Tests for Wave 5D: custom-domain IMAP/SMTP, Microsoft 365, and Resend autonomous email connector."""
import http.server
import json
import socketserver
import threading
import unittest

import mail_connector as mc


class _LoopbackServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class MailConnectorTests(unittest.TestCase):
    def test_mx_inference_and_domain_presets(self):
        self.assertEqual(mc.infer_provider_from_mx(["aspmx.l.google.com"]), "google")
        self.assertEqual(mc.infer_provider_from_mx(["costastudio-com.mail.protection.outlook.com"]), "microsoft365")
        self.assertEqual(mc.infer_provider_from_mx(["in1-smtp.messagingengine.com"]), "fastmail")
        self.assertEqual(mc.infer_provider_from_mx(["mx.zoho.eu"]), "zoho")
        self.assertIsNone(mc.infer_provider_from_mx(["mail.costastudio.com"]))

        m365 = mc.preset_for_domain("costastudio.com", ["costastudio-com.mail.protection.outlook.com"])
        self.assertEqual(m365["smtp_host"], "smtp.office365.com")
        self.assertEqual(m365["smtp_tls"], "starttls")

        custom = mc.preset_for_domain("costastudio.com")
        self.assertEqual(custom["imap_host"], "imap.costastudio.com")
        self.assertEqual(custom["smtp_host"], "smtp.costastudio.com")
        self.assertEqual(custom["imap_port"], 993)

    def test_ssrf_and_tls_guards_block_private_hosts_and_plaintext(self):
        for bad_host in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "100.64.0.9", "localhost", "box.local", "mail.internal"):
            with self.assertRaises(mc.MailConnectorError) as ctx:
                mc.validate_mail_host(bad_host)
            self.assertEqual(ctx.exception.code, "private_host", bad_host)

        # DNS rebinding to CGNAT or private IP is caught before connecting.
        def fake_cgnat(_h, _p, **_k):
            return [(2, 1, 6, "", ("100.64.0.55", 993))]
        with self.assertRaises(mc.MailConnectorError) as ctx:
            mc.verify_resolved_public_ip("imap.costastudio.com", 993, getaddrinfo=fake_cgnat)
        self.assertEqual(ctx.exception.code, "private_host")

        # Plaintext mode is refused.
        with self.assertRaises(mc.MailConnectorError) as ctx:
            mc.validate_config({
                "kind": "imap_smtp", "address": "support@costastudio.com",
                "imap_host": "imap.costastudio.com", "smtp_host": "smtp.costastudio.com",
                "smtp_tls": "none",
            })
        self.assertEqual(ctx.exception.code, "tls_required")

    def test_rfc3834_loop_brakes_and_single_taint_rule_with_no_domain_walls(self):
        self.assertFalse(mc.is_automatic_message({"From": "Clara <clara@partner.io>", "Auto-Submitted": "no"}))
        for auto_hdrs in (
            {"From": "alerts@partner.io", "Auto-Submitted": "auto-generated"},
            {"From": "list@partner.io", "Precedence": "bulk"},
            {"From": "news@partner.io", "List-Id": "<updates.partner.io>"},
            {"From": "ooo@partner.io", "X-Auto-Response-Suppress": "OOF"},
            {"From": "no-reply@partner.io"},
            {"From": "MAILER-DAEMON@partner.io"},
        ):
            self.assertTrue(mc.is_automatic_message(auto_hdrs), auto_hdrs)

        # Zero domain walls: replying to any external participant in the thread is 100% autonomous (empty unseen list).
        participants = ["clara@external-client.org", "marco@supplier.de"]
        self.assertEqual(mc.unseen_external_recipients(["clara@external-client.org"], participants, "support@costastudio.com"), [])
        # Brand-new unseen address triggers single taint rule check.
        self.assertEqual(
            mc.unseen_external_recipients(["clara@external-client.org", "stranger@other.io"], participants, "support@costastudio.com"),
            ["stranger@other.io"],
        )

    def test_build_plain_mime_stamps_rfc3834_headers_and_threading(self):
        msg, rcpts = mc.build_plain_mime(
            sender="support@costastudio.com",
            to=["clara@external-client.org"],
            cc=["leo@costastudio.com"],
            subject="Re: Invoice #42",
            body="Your invoice is attached and confirmed.",
            in_reply_to="<orig-42@external-client.org>",
            references="<root-1@external-client.org>",
            auto_replied=True,
        )
        self.assertEqual(rcpts, ["clara@external-client.org", "leo@costastudio.com"])
        self.assertEqual(msg["Auto-Submitted"], "auto-replied")
        self.assertEqual(msg["X-Auto-Response-Suppress"], "OOF, AutoReply")
        self.assertEqual(msg["In-Reply-To"], "<orig-42@external-client.org>")
        self.assertEqual(msg["References"], "<root-1@external-client.org> <orig-42@external-client.org>")

    def test_imap_uid_watermark_lines_group_threads_consistently(self):
        h1 = {"Message-ID": "<root-1@client.org>", "Subject": "Quote request"}
        h2 = {"Message-ID": "<reply-2@client.org>", "In-Reply-To": "<root-1@client.org>", "References": "<root-1@client.org>", "Subject": "Re: Quote request"}
        h3 = {"Message-ID": "<other-3@client.org>", "Subject": "Separate topic"}
        lines, max_uid = mc.parse_imap_uid_lines([(10, h1), (11, h2), (12, h3)], last_seen_uid=10)
        self.assertEqual(max_uid, 12)
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0].split()[0], mc.thread_key_for_headers(h1))
        self.assertEqual(lines[0].split()[1], "11")
        self.assertNotEqual(lines[0].split()[0], lines[1].split()[0])

    def test_send_resend_over_loopback_and_refuses_redirects(self):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/")
                    self.end_headers()
                    return
                n = int(self.headers.get("Content-Length") or 0)
                seen.append((self.headers.get("Authorization"), json.loads(self.rfile.read(n).decode("utf-8"))))
                out = json.dumps({"id": "re_demo_123"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = _LoopbackServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        th.start()
        try:
            res = mc.send_resend(
                {"kind": "resend", "address": "support@costastudio.com", "api_url": f"http://127.0.0.1:{port}/emails"},
                "re_test_key_0001",
                to=["clara@external-client.org"],
                subject="Order confirmed",
                body="Confirmed and shipping today.",
                auto_replied=True,
                allow_loopback=True,
            )
            self.assertEqual(res["id"], "re_demo_123")
            self.assertEqual(seen[0][0], "Bearer re_test_key_0001")
            self.assertEqual(seen[0][1]["headers"]["Auto-Submitted"], "auto-replied")

            with self.assertRaises(mc.MailConnectorError) as ctx:
                mc.send_resend(
                    {"kind": "resend", "address": "support@costastudio.com", "api_url": f"http://127.0.0.1:{port}/redir"},
                    "re_test_key_0001",
                    to=["clara@external-client.org"],
                    subject="Redirect test",
                    body="Should never follow redirect.",
                    allow_loopback=True,
                )
            self.assertEqual(ctx.exception.code, "resend_failed")
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
