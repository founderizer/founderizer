"""Custom-domain IMAP/SMTP, Microsoft 365, and Resend autonomous email connector (Wave 5D).

Designed so SMB founders can connect ANY business domain email to their autonomous agents in seconds without hunting
for server ports or suffering recipient-domain walls:
- Built-in auto-discovery presets for Google Workspace, Microsoft 365, Fastmail, Zoho Mail, iCloud Mail, and Resend,
  plus MX-host inference (`infer_provider_from_mx`) and automatic `imap.<domain>` / `smtp.<domain>` defaults.
- Zero-dependency Python stdlib (`imaplib`, `smtplib`, `ssl`, `email`, `urllib.request`).
- Strict TLS 1.2+ transport (refuses plaintext IMAP/SMTP outside explicit loopback tests) and SSRF host validation
  (refuses private RFC 1918, loopback, link-local, CGNAT 100.64.0.0/10, and `.local` addresses).
- Zero recipient-domain walls: agents send autonomously to any external recipient by default.
- Built-in RFC 3834 loop brakes (`is_automatic_message` + `Auto-Submitted: auto-replied` & `X-Auto-Response-Suppress`)
  and Hub taint-rule recipient check (`unseen_external_recipients`).
- Inbound IMAP UID-watermark polling (`parse_imap_uid_lines`) producing `<thread_key> <uid>` lines compatible with
  Hub's read-check wake-up contract.
"""
import email
import email.header
import email.message
import email.policy
import email.utils
import hashlib
import imaplib
import ipaddress
import json
import re
import smtplib
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
AUTO_SENDER_RE = re.compile(
    r"^(?:no[-_.]?reply|noreply|do[-_.]?not[-_.]?reply|mailer-daemon|postmaster|bounce[s+]?|auto[-_.]?reply)@",
    re.IGNORECASE,
)
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
USER_AGENT = "Founderizer-Mail/1"
RESEND_API_URL = "https://api.resend.com/emails"

PROVIDER_PRESETS = {
    "google": {
        "id": "google",
        "label": "Google Workspace / Gmail",
        "imap_host": "imap.gmail.com",
        "imap_port": 993,
        "imap_tls": "implicit",
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 465,
        "smtp_tls": "implicit",
        "mx_suffixes": ("google.com", "googlemail.com", "aspmx.l.google.com"),
    },
    "microsoft365": {
        "id": "microsoft365",
        "label": "Microsoft 365 / Outlook",
        "imap_host": "outlook.office365.com",
        "imap_port": 993,
        "imap_tls": "implicit",
        "smtp_host": "smtp.office365.com",
        "smtp_port": 587,
        "smtp_tls": "starttls",
        "mx_suffixes": ("protection.outlook.com", "mail.protection.outlook.com", "olc.protection.outlook.com"),
    },
    "fastmail": {
        "id": "fastmail",
        "label": "Fastmail",
        "imap_host": "imap.fastmail.com",
        "imap_port": 993,
        "imap_tls": "implicit",
        "smtp_host": "smtp.fastmail.com",
        "smtp_port": 465,
        "smtp_tls": "implicit",
        "mx_suffixes": ("messagingengine.com",),
    },
    "zoho": {
        "id": "zoho",
        "label": "Zoho Mail",
        "imap_host": "imap.zoho.com",
        "imap_port": 993,
        "imap_tls": "implicit",
        "smtp_host": "smtp.zoho.com",
        "smtp_port": 465,
        "smtp_tls": "implicit",
        "mx_suffixes": ("zoho.com", "zoho.eu", "zohomail.com"),
    },
    "icloud": {
        "id": "icloud",
        "label": "iCloud Mail",
        "imap_host": "imap.mail.me.com",
        "imap_port": 993,
        "imap_tls": "implicit",
        "smtp_host": "smtp.mail.me.com",
        "smtp_port": 587,
        "smtp_tls": "starttls",
        "mx_suffixes": ("mail.icloud.com",),
    },
    "resend": {
        "id": "resend",
        "label": "Resend (HTTPS API)",
        "api_url": RESEND_API_URL,
        "mx_suffixes": ("amazonses.com",),
    },
}


class MailConnectorError(ValueError):
    """Typed, non-technical error raised by the custom-domain mail connector."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def tls_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def validate_email_address(raw):
    """Strictly validate one mailbox address (no CRLF, no display-name smuggling, no recipient-domain wall)."""
    if not isinstance(raw, str) or CONTROL_RE.search(raw):
        raise MailConnectorError("invalid_email", "Email address contains invalid characters.")
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 254 or not EMAIL_RE.fullmatch(cleaned):
        raise MailConnectorError("invalid_email", f"Invalid email address: {cleaned[:80]!r}")
    local, domain = cleaned.rsplit("@", 1)
    return f"{local}@{domain.lower()}"


def validate_mail_host(host, *, allow_loopback=False):
    """Verify a mail server hostname is a safe public FQDN (blocks private IPs, CGNAT, loopback, `.local`)."""
    if not isinstance(host, str) or CONTROL_RE.search(host):
        raise MailConnectorError("invalid_host", "Mail server hostname is invalid.")
    h = host.strip().lower().rstrip(".")
    if not h:
        raise MailConnectorError("invalid_host", "Mail server hostname is required.")
    if h == "localhost" or h.endswith(".local") or h.endswith(".internal") or h.endswith(".lan"):
        if allow_loopback and h == "localhost":
            return h
        raise MailConnectorError("private_host", "Mail server must be a public hostname (not local or .local).")
    is_ip = False
    try:
        ip = ipaddress.ip_address(h)
        is_ip = True
    except ValueError:
        ip = None
    if is_ip:
        if allow_loopback and ip.is_loopback:
            return h
        raise MailConnectorError("private_host", "Use the mail server's domain name (not a raw IP address).")
    if not HOST_RE.fullmatch(h):
        raise MailConnectorError("invalid_host", f"Invalid mail server hostname: {h[:80]!r}")
    return h


def verify_resolved_public_ip(host, port, *, allow_loopback=False, getaddrinfo=socket.getaddrinfo):
    """Guard against DNS rebinding to private, loopback, link-local, or Tailscale CGNAT addresses."""
    try:
        infos = getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except OSError:
        raise MailConnectorError("dns_failed", f"Could not resolve mail server {host}.") from None
    if not infos:
        raise MailConnectorError("dns_failed", f"No address found for mail server {host}.")
    for _, _, _, _, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if allow_loopback and ip.is_loopback:
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified or (ip.version == 4 and ip in CGNAT_NET)):
            raise MailConnectorError("private_host", f"Mail server {host} resolved to a non-public address.")


def infer_provider_from_mx(mx_hosts):
    """Infer a known mail provider preset ID from MX hostnames, or None for custom IMAP/SMTP."""
    for raw in mx_hosts or ():
        h = str(raw or "").strip().lower().rstrip(".")
        if not h:
            continue
        for pid, preset in PROVIDER_PRESETS.items():
            for suf in preset.get("mx_suffixes", ()):
                if h == suf or h.endswith("." + suf):
                    return pid
    return None


def preset_for_domain(domain, mx_hosts=None):
    """Suggest ready-to-use IMAP/SMTP config for a business domain (one-click zero-jargon setup)."""
    d = validate_mail_host(domain)
    inferred = infer_provider_from_mx(mx_hosts)
    if inferred and inferred in PROVIDER_PRESETS and "imap_host" in PROVIDER_PRESETS[inferred]:
        return dict(PROVIDER_PRESETS[inferred])
    return {
        "id": "custom",
        "label": f"Custom IMAP / SMTP ({d})",
        "imap_host": f"imap.{d}",
        "imap_port": 993,
        "imap_tls": "implicit",
        "smtp_host": f"smtp.{d}",
        "smtp_port": 465,
        "smtp_tls": "implicit",
    }


def validate_config(cfg, *, allow_loopback=False):
    """Validate and normalize a custom-domain IMAP/SMTP or Resend connector configuration."""
    if not isinstance(cfg, dict):
        raise MailConnectorError("invalid_config", "Email configuration must be a JSON object.")
    kind = str(cfg.get("kind") or "imap_smtp").strip().lower()
    address = validate_email_address(cfg.get("address"))
    if kind == "resend":
        api_url = str(cfg.get("api_url") or RESEND_API_URL).strip()
        parsed = urllib.parse.urlsplit(api_url)
        if parsed.scheme != "https" and not (allow_loopback and parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost")):
            raise MailConnectorError("tls_required", "Resend endpoint must use HTTPS.")
        return {"kind": "resend", "address": address, "api_url": api_url}
    if kind != "imap_smtp":
        raise MailConnectorError("invalid_config", "Unsupported mail connector kind (use imap_smtp or resend).")
    imap_host = validate_mail_host(cfg.get("imap_host"), allow_loopback=allow_loopback)
    smtp_host = validate_mail_host(cfg.get("smtp_host"), allow_loopback=allow_loopback)
    imap_port = int(cfg.get("imap_port", 993))
    smtp_port = int(cfg.get("smtp_port", 465))
    if not (1 <= imap_port <= 65535 and 1 <= smtp_port <= 65535):
        raise MailConnectorError("invalid_port", "IMAP and SMTP ports must be between 1 and 65535.")
    imap_tls = str(cfg.get("imap_tls") or ("implicit" if imap_port == 993 else "starttls")).lower()
    smtp_tls = str(cfg.get("smtp_tls") or ("implicit" if smtp_port == 465 else "starttls")).lower()
    if imap_tls not in ("implicit", "starttls") or smtp_tls not in ("implicit", "starttls"):
        raise MailConnectorError("tls_required", "TLS (implicit or starttls) is required for IMAP and SMTP.")
    username = str(cfg.get("username") or address).strip()
    if not username or CONTROL_RE.search(username):
        raise MailConnectorError("invalid_config", "Username contains invalid characters.")
    return {
        "kind": "imap_smtp",
        "address": address,
        "username": username,
        "imap_host": imap_host,
        "imap_port": imap_port,
        "imap_tls": imap_tls,
        "smtp_host": smtp_host,
        "smtp_port": smtp_port,
        "smtp_tls": smtp_tls,
        "folder": str(cfg.get("folder") or "INBOX").strip() or "INBOX",
    }


def extract_addresses(header_value):
    """Extract normalized lowercase addresses from a From/To/Cc/Reply-To header."""
    if not header_value:
        return []
    out = []
    for _, addr in email.utils.getaddresses([str(header_value)]):
        low = addr.strip().lower()
        if low and "@" in low and low not in out:
            out.append(low)
    return out


def is_automatic_message(headers):
    """RFC 3834 auto-responder loop brake: True if replying could trigger a mail loop or bounce."""
    low = {str(k).lower(): str(v).strip() for k, v in (headers or {}).items()}
    auto_sub = low.get("auto-submitted", "").lower()
    if auto_sub and auto_sub != "no":
        return True
    if low.get("precedence", "").lower() in ("bulk", "list", "junk", "auto_reply"):
        return True
    if low.get("list-id") or low.get("x-auto-response-suppress"):
        return True
    senders = extract_addresses(low.get("reply-to") or low.get("from") or "")
    return any(AUTO_SENDER_RE.match(addr) for addr in senders)


def unseen_external_recipients(recipients, thread_participants, own_address=None):
    """Single Hub taint rule: return any recipients NOT present in the read email thread's participants.
    Zero recipient-domain walls — replying to any external thread participant returns [] (100% autonomous)."""
    known = {a.strip().lower() for a in (thread_participants or ()) if isinstance(a, str) and a.strip()}
    if own_address:
        known.add(own_address.strip().lower())
    unseen = []
    for raw in recipients or ():
        addr = validate_email_address(raw).lower()
        if addr not in known and addr not in unseen:
            unseen.append(addr)
    return unseen


def build_plain_mime(*, sender, to, subject, body, cc=(), bcc=(), in_reply_to=None, references=None,
                     auto_replied=False):
    """Build a clean UTF-8 plain-text EmailMessage with optional RFC 3834 loop-brake headers."""
    sender_clean = validate_email_address(sender)
    to_list = [validate_email_address(a) for a in (to or ())]
    cc_list = [validate_email_address(a) for a in (cc or ())]
    bcc_list = [validate_email_address(a) for a in (bcc or ())]
    if not to_list:
        raise MailConnectorError("missing_recipient", "At least one recipient email address is required.")
    if not isinstance(subject, str) or "\r" in subject or "\n" in subject or len(subject) > 500:
        raise MailConnectorError("invalid_subject", "Email subject must be a single line up to 500 characters.")
    if not isinstance(body, str) or not body.strip() or len(body) > 100000:
        raise MailConnectorError("invalid_body", "Email body must be 1 to 100,000 characters.")
    msg = email.message.EmailMessage(policy=email.policy.SMTP)
    msg["From"] = sender_clean
    msg["To"] = ", ".join(to_list)
    if cc_list:
        msg["Cc"] = ", ".join(cc_list)
    msg["Subject"] = subject.strip()
    msg["Date"] = email.utils.formatdate(usegmt=True)
    msg["Message-ID"] = email.utils.make_msgid(domain=sender_clean.rsplit("@", 1)[1])
    if in_reply_to:
        val = str(in_reply_to).strip()
        if "\r" in val or "\n" in val:
            raise MailConnectorError("invalid_header", "In-Reply-To contains a line break.")
        msg["In-Reply-To"] = val
        refs = f"{references.strip()} {val}".strip() if references else val
        if "\r" not in refs and "\n" not in refs:
            msg["References"] = refs
    if auto_replied:
        msg["Auto-Submitted"] = "auto-replied"
        msg["X-Auto-Response-Suppress"] = "OOF, AutoReply"
    msg.set_content(body, subtype="plain", charset="utf-8")
    return msg, to_list + cc_list + bcc_list


def send_smtp(cfg, password, *, to, subject, body, cc=(), bcc=(), in_reply_to=None, references=None,
              auto_replied=False, timeout=20, allow_loopback=False):
    """Send one autonomous plain-text email over TLS-enforced SMTP."""
    norm = validate_config(cfg, allow_loopback=allow_loopback)
    if norm["kind"] != "imap_smtp":
        raise MailConnectorError("invalid_config", "send_smtp requires kind='imap_smtp'.")
    verify_resolved_public_ip(norm["smtp_host"], norm["smtp_port"], allow_loopback=allow_loopback)
    msg, all_rcpts = build_plain_mime(
        sender=norm["address"], to=to, cc=cc, bcc=bcc, subject=subject, body=body,
        in_reply_to=in_reply_to, references=references, auto_replied=auto_replied,
    )
    ctx = tls_context()
    try:
        if norm["smtp_tls"] == "implicit":
            with smtplib.SMTP_SSL(norm["smtp_host"], norm["smtp_port"], timeout=timeout, context=ctx) as client:
                client.login(norm["username"], password)
                client.send_message(msg, from_addr=norm["address"], to_addrs=all_rcpts)
        else:
            with smtplib.SMTP(norm["smtp_host"], norm["smtp_port"], timeout=timeout) as client:
                client.ehlo()
                client.starttls(context=ctx)
                client.ehlo()
                client.login(norm["username"], password)
                client.send_message(msg, from_addr=norm["address"], to_addrs=all_rcpts)
    except smtplib.SMTPAuthenticationError:
        raise MailConnectorError("auth_failed", "Email provider rejected the username or app password.") from None
    except (smtplib.SMTPException, OSError, ssl.SSLError):
        raise MailConnectorError("smtp_failed", f"Could not send via {norm['smtp_host']}.") from None
    return {"message_id": msg["Message-ID"], "from": norm["address"], "to": all_rcpts, "subject": msg["Subject"]}


def send_resend(cfg, api_key, *, to, subject, body, cc=(), bcc=(), in_reply_to=None, auto_replied=False,
                timeout=20, allow_loopback=False):
    """Send one autonomous plain-text email over Resend HTTPS API (ideal for VPSs where outbound SMTP is blocked)."""
    norm = validate_config(cfg, allow_loopback=allow_loopback)
    if norm["kind"] != "resend":
        raise MailConnectorError("invalid_config", "send_resend requires kind='resend'.")
    if not isinstance(api_key, str) or not api_key.strip() or CONTROL_RE.search(api_key):
        raise MailConnectorError("auth_failed", "Resend API key is missing or invalid.")
    msg, _ = build_plain_mime(
        sender=norm["address"], to=to, cc=cc, bcc=bcc, subject=subject, body=body,
        in_reply_to=in_reply_to, auto_replied=auto_replied,
    )
    headers_map = {}
    if in_reply_to:
        headers_map["In-Reply-To"] = str(in_reply_to).strip()
    if auto_replied:
        headers_map["Auto-Submitted"] = "auto-replied"
        headers_map["X-Auto-Response-Suppress"] = "OOF, AutoReply"
    payload = {
        "from": norm["address"],
        "to": [validate_email_address(a) for a in to],
        "subject": msg["Subject"],
        "text": body,
    }
    if cc:
        payload["cc"] = [validate_email_address(a) for a in cc]
    if bcc:
        payload["bcc"] = [validate_email_address(a) for a in bcc]
    if headers_map:
        payload["headers"] = headers_map
    req = urllib.request.Request(
        norm["api_url"],
        data=json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key.strip()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(16384)
            ans = json.loads(raw.decode("utf-8")) if raw else {}
    except urllib.error.HTTPError as e:
        code = "auth_failed" if e.code in (401, 403) else "resend_failed"
        raise MailConnectorError(code, f"Resend API returned HTTP {e.code}.") from None
    except (OSError, ValueError):
        raise MailConnectorError("resend_unreachable", "Could not reach Resend API.") from None
    return {"id": ans.get("id") if isinstance(ans, dict) else None, "from": norm["address"], "to": payload["to"]}


def thread_key_for_headers(headers):
    """Stable short thread key derived from References/In-Reply-To/Message-ID/Subject (matches gmail_label format)."""
    low = {str(k).lower(): str(v).strip() for k, v in (headers or {}).items()}
    refs = low.get("references") or ""
    first_ref = refs.split()[0] if refs.split() else ""
    anchor = first_ref or low.get("in-reply-to") or low.get("message-id") or re.sub(r"^(?:re|fwd?):\s*", "", low.get("subject", ""), flags=re.I)
    digest = hashlib.sha256(anchor.encode("utf-8", "replace")).hexdigest()[:16]
    return f"th-{digest}"


def parse_imap_uid_lines(uid_headers, last_seen_uid=0):
    """Turn [(uid_int, headers_dict), ...] into Hub read-check lines (`<thread_key> <uid>`) strictly newer than watermark."""
    lines, max_uid = [], int(last_seen_uid or 0)
    for uid, hdrs in sorted(uid_headers, key=lambda x: int(x[0])):
        uid_i = int(uid)
        if uid_i <= int(last_seen_uid or 0):
            continue
        lines.append(f"{thread_key_for_headers(hdrs)} {uid_i}")
        if uid_i > max_uid:
            max_uid = uid_i
    return lines, max_uid


def test_imap_connection(cfg, password, *, timeout=15, allow_loopback=False):
    """Verify IMAP TLS login + folder selection, returning calm non-technical status."""
    norm = validate_config(cfg, allow_loopback=allow_loopback)
    verify_resolved_public_ip(norm["imap_host"], norm["imap_port"], allow_loopback=allow_loopback)
    ctx = tls_context()
    try:
        if norm["imap_tls"] == "implicit":
            with imaplib.IMAP4_SSL(norm["imap_host"], norm["imap_port"], ssl_context=ctx, timeout=timeout) as box:
                box.login(norm["username"], password)
                status, _ = box.select(norm["folder"], readonly=True)
                if status != "OK":
                    raise MailConnectorError("folder_missing", f"Mailbox folder {norm['folder']} could not be opened.")
        else:
            with imaplib.IMAP4(norm["imap_host"], norm["imap_port"], timeout=timeout) as box:
                box.starttls(ssl_context=ctx)
                box.login(norm["username"], password)
                status, _ = box.select(norm["folder"], readonly=True)
                if status != "OK":
                    raise MailConnectorError("folder_missing", f"Mailbox folder {norm['folder']} could not be opened.")
    except MailConnectorError:
        raise
    except imaplib.IMAP4.error:
        raise MailConnectorError("auth_failed", "Email provider rejected the IMAP username or app password.") from None
    except (OSError, ssl.SSLError):
        raise MailConnectorError("imap_failed", f"Could not connect to {norm['imap_host']}.") from None
    return {"ok": True, "address": norm["address"], "folder": norm["folder"]}
