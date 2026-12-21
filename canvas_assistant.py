"""Living Company Canvas assistant, typed operation validator, and safe website metadata parser (Track A · Wave 2E).

Pure Python standard-library module matching `app/Sources/FleetCore/CompanyCanvasEngine.swift` 1:1.

Security invariants (FABLE-REVIEW-V4 §A.4, V4-M10, FABLE-REVIEW-V5 §V5-M4):
- Proposal-only: never writes to `team.json`, never creates agents or grants secrets directly. Every assistant turn
  returns validated `CanvasDecisionCard`s whose typed `CanvasOperation`s pass atomic `apply_operations()` validation.
- Secret-leak guard: messages containing API keys, tokens, or private key headers are refused immediately before any
  storage or model invocation.
- Hybrid Human+AI Teams (`V5-M4`): `invite_human` is strictly forbidden on `role == "manager"`, stores work email
  only (the invited teammate sets their display name on join), and never sends invites by itself.
- Website metadata (`V4-M10`): `safe_website_url()` refuses loopback, RFC 1918 private, link-local, CGNAT `100.64/10`
  (Tailscale), multicast, `.local`, `.internal`, IP literals, and embedded credentials; `extract_website_hints()`
  strips tags/scripts and wraps output strictly as `untrusted_website_data` requiring owner preview.
"""

import copy
from html import unescape
import ipaddress
import json
import math
import re
from urllib.parse import urlsplit

COORDINATE_LIMIT = 100_000.0
MAX_NODES = 64
MAX_CARDS = 6
MAX_OPS_PER_CARD = 12
MAX_MESSAGE_LEN = 4000
FIRST_JOB_AGENTS = 2          # while the fleet's first job runs (hub first_jobs_open): the Manager and 1 Specialist

AGENT_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
RESERVED_IDS = frozenset({"owner", "hub", "system", "admin", "fleet", "all", "everyone", "none", "null"})
ROLES = frozenset({"manager", "lead", "worker"})
CAPABILITIES = frozenset({"shell", "web", "browser"})
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
FORBIDDEN_TLDS = frozenset({"local", "localhost", "internal", "lan", "home", "arpa", "localdomain", "intranet"})

# Default capabilities fail closed (Unhobbling Slice 5a). A node that comes without a capabilities list gets the Shell
# box only when it is the Manager or its title names technical work (engineering, development, ops, QA, release).
# A title that names customer-facing or public work (support, sales, marketing, community, chat, front desk) is
# Shell-off even when it also names technical work ("Support Engineer", "Marketing Ops"). Every other title is
# Shell-off. An explicit capabilities list is always kept as given. The Browser box goes only with the Shell box (hub D2).
SHELL_TITLE_RE = re.compile(
    r"\b(?:engineer\w*|developer\w*|dev|devops|sre|ops|operations|infra|infrastructure|platform|qa|quality assurance"
    r"|test(?:er|ers|ing)?|release|releases|build|builds|backend|back-end|frontend|front-end|full-?stack|programmer\w*"
    r"|software|sysadmin|tech|technical|cto)\b",
    re.IGNORECASE,
)
PUBLIC_TITLE_RE = re.compile(
    r"\b(?:support|customers?|clients?|success|care|help\s?desk|front\s?desk|reception\w*|concierge|marketing|social"
    r"|community|sales|sdr|bdr|account executive|public|chat|inbox|intake|orders?|outreach|relations|advocate\w*"
    r"|evangelist\w*|communications?|pr)\b",
    re.IGNORECASE,
)
BROWSER_TITLE_RE = re.compile(r"\b(?:qa|browser|design|social|research)\b", re.IGNORECASE)

# Patterns matching API keys, OAuth/PAT tokens, Tailscale auth keys, and PEM private keys (GuideBoxRefusal parity).
SECRET_PATTERNS = (
    re.compile(r"\bsk-(?:ant|proj|live|test|or-v1)?-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\btskey-(?:auth|api|client)-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bdop_v1_[0-9a-f]{32,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
)

PROPOSAL_TAG_RE = re.compile(r"<canvas_proposal>\s*(.*?)\s*</canvas_proposal>", re.DOTALL | re.IGNORECASE)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.DOTALL | re.IGNORECASE)
META_DESC_RE = re.compile(
    r'<meta\b[^>]*\b(?:name|property)\s*=\s*["\'](?:description|og:description)["\'][^>]*\bcontent\s*=\s*["\']([^"\']*)["\']'
    r'|<meta\b[^>]*\bcontent\s*=\s*["\']([^"\']*)["\'][^>]*\b(?:name|property)\s*=\s*["\'](?:description|og:description)["\']',
    re.DOTALL | re.IGNORECASE,
)
TAG_RE = re.compile(r"<[^>]+>")


class CanvasError(ValueError):
    """Raised when a canvas operation or proposal violates a structural or security invariant."""
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def looks_like_secret(text):
    """True when `text` appears to contain an API key, token, or private key block."""
    if not isinstance(text, str) or not text:
        return False
    return any(pat.search(text) for pat in SECRET_PATTERNS)


def valid_email(raw):
    """Validate and normalize a work email address (returns normalized lowercase email or None)."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    if len(cleaned) > 254 or not EMAIL_RE.fullmatch(cleaned):
        return None
    return cleaned


def safe_website_url(raw):
    """Validate and normalize a company website URL per V4-M10 (refuses private/loopback/link-local/CGNAT/.local/IPs)."""
    if not isinstance(raw, str):
        raise CanvasError("invalid_website", "Website must be a text URL or domain.")
    text = raw.strip()
    if not text or len(text) > 512 or any(ch in text for ch in ("\r", "\n", "\x00", " ", "\t")):
        raise CanvasError("invalid_website", "Enter a valid public website address.")
    if "://" not in text:
        text = "https://" + text
    try:
        parsed = urlsplit(text)
        port = parsed.port              # urlsplit raises ValueError for a bad port or a broken [IPv6] host
        hostname = parsed.hostname
    except ValueError:
        raise CanvasError("invalid_website", "Enter a valid public website address.") from None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise CanvasError("invalid_website", "Only http and https website addresses are allowed.")
    if parsed.username or parsed.password:
        raise CanvasError("invalid_website", "Website addresses cannot include credentials.")
    host = (hostname or "").rstrip(".").lower()
    if not host or len(host) > 253:
        raise CanvasError("invalid_website", "Enter a valid public domain name.")
    # Reject any IP literal (IPv4 or IPv6, public or private) so a user or attacker cannot target internal endpoints.
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        raise CanvasError("private_website", "Use a public domain name rather than an IP address.")
    labels = host.split(".")
    if len(labels) < 2 or labels[-1] in FORBIDDEN_TLDS or host == "localhost":
        raise CanvasError("private_website", "Local and private hostnames cannot be fetched.")
    if any(not DOMAIN_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise CanvasError("invalid_website", "Enter a valid public domain name.")
    if port is not None and port not in (80, 443):
        raise CanvasError("invalid_website", "Use a standard web port (80 or 443).")
    path = parsed.path or ""
    return f"{scheme}://{host}{path}"


def _clean_plain(raw, limit):
    text = unescape(TAG_RE.sub(" ", raw or ""))
    text = " ".join(text.split()).strip()
    return text[:limit].strip()


def extract_website_hints(html_text, url):
    """Extract bounded plain-text title & description strictly tagged as untrusted outside data (V4-M10)."""
    canonical = safe_website_url(url)
    host = urlsplit(canonical).hostname or ""
    sample = (html_text if isinstance(html_text, str) else "")[:131072]
    m_title = TITLE_RE.search(sample)
    title = _clean_plain(m_title.group(1), 80) if m_title else ""
    m_desc = META_DESC_RE.search(sample)
    desc = _clean_plain((m_desc.group(1) or m_desc.group(2) or ""), 220) if m_desc else ""
    # Derive a clean company-name suggestion from the first segment of <title> or the domain stem.
    stem = host.split(".")[0].replace("-", " ").title() if host else ""
    company_name = title.split(" - ")[0].split(" | ")[0].split(" — ")[0].strip()[:60] or stem
    return {
        "source": "untrusted_website_data",
        "requires_owner_preview": True,
        "url": canonical,
        "company_name": company_name,
        "summary": desc,
    }


def _node(agent_id, display_name, role, title, instructions="", reports_to=None,
          capabilities=("shell", "web"), position=None, invited_email=None):
    return {
        "id": agent_id,
        "display_name": display_name,
        "role": role,
        "title": title,
        "instructions": instructions,
        "reports_to": reports_to,
        "capabilities": list(capabilities),
        "position": position,
        "invited_email": invited_email,
    }


def starter_templates():
    """The 5 starter company templates matching CompanyCanvasEngine.swift 1:1 (example names only)."""
    juno = _node(
        "manager", "Juno", "manager", "Fleet Manager",
        "Coordinate the team, keep priorities clear, and escalate high-stakes decisions.",
        reports_to=None, capabilities=("shell", "web"),
    )
    return [
        {
            "id": "agency",
            "label": "Agency & Studio",
            "nodes": [
                copy.deepcopy(juno),
                _node("marco", "Marco", "lead", "Sales Lead",
                      "Qualify inbound leads, keep pipeline notes crisp, and draft tailored proposals.",
                      reports_to="manager"),
                _node("sofia", "Sofía", "worker", "Client Proposals",
                      "Prepare scope documents and follow up on open quotes using company pricing guides.",
                      reports_to="marco"),
                _node("leo", "Leo", "lead", "Client Delivery Lead",
                      "Track active client milestones, coordinate deliverables, and spot timeline risks early.",
                      reports_to="manager"),
                _node("iris", "Iris", "worker", "Client Support",
                      "Answer routine client questions quickly using approved playbooks and escalate edge cases.",
                      reports_to="leo", capabilities=("web",)),
            ],
        },
        {
            "id": "saas",
            "label": "Software & SaaS",
            "nodes": [
                copy.deepcopy(juno),
                _node("marco", "Marco", "lead", "Engineering Lead",
                      "Review pull requests, triage regressions, and keep release notes accurate.",
                      reports_to="manager"),
                _node("leo", "Leo", "worker", "QA & Release",
                      "Verify builds, reproduce bug reports cleanly, and check staging flows.",
                      reports_to="marco", capabilities=("shell", "web", "browser")),
                _node("sofia", "Sofía", "lead", "Customer Success Lead",
                      "Onboard new accounts, monitor renewal health, and route product feedback.",
                      reports_to="manager"),
                _node("iris", "Iris", "worker", "Support Specialist",
                      "Resolve billing and how-to tickets autonomously using the help center.",
                      reports_to="sofia", capabilities=("web",)),
            ],
        },
        {
            "id": "ecommerce",
            "label": "E-Commerce & Retail",
            "nodes": [
                copy.deepcopy(juno),
                _node("sofia", "Sofía", "lead", "Customer Care Lead",
                      "Handle order inquiries, returns, and carrier escalations with a warm tone.",
                      reports_to="manager"),
                _node("iris", "Iris", "worker", "Order Support",
                      "Answer shipping status and exchange requests according to store policy.",
                      reports_to="sofia", capabilities=("web",)),
                _node("marco", "Marco", "lead", "Merchandising & Growth",
                      "Monitor inventory velocity, supplier lead times, and campaign performance.",
                      reports_to="manager"),
            ],
        },
        {
            "id": "services",
            "label": "Operations & Services",
            "nodes": [
                copy.deepcopy(juno),
                _node("marco", "Marco", "lead", "Operations Lead",
                      "Coordinate scheduling, vendor follow-ups, and weekly operating summaries.",
                      reports_to="manager"),
                _node("sofia", "Sofía", "worker", "Finance & Admin",
                      "Reconcile invoices, track overdue payments, and prepare monthly summaries.",
                      reports_to="marco"),
                _node("iris", "Iris", "worker", "Front Desk",
                      "Respond to inbound inquiries and book intro calls with clear next steps.",
                      reports_to="manager", capabilities=("web",)),
            ],
        },
        {
            "id": "blank",
            "label": "Start Blank",
            "nodes": [copy.deepcopy(juno)],
        },
    ]


def default_capabilities(role, title):
    """Fail-closed capabilities for a node that comes without a list (Slice 5a): Shell-on only for the Manager and
    for technical titles that do not also name customer-facing or public work; the Browser box only with the Shell box."""
    title = title if isinstance(title, str) else ""
    if role == "manager":
        return ["shell", "web"]
    if PUBLIC_TITLE_RE.search(title) or not SHELL_TITLE_RE.search(title):
        return ["web"]
    return ["shell", "web", "browser"] if BROWSER_TITLE_RE.search(title) else ["shell", "web"]


# Day-0 Role Packs and Workflow Blueprints: data only, hub side. A blueprint's id is the app's first job
# (Onboarding.swift OnboardingJob), and its first_job_id is the title of exactly one hub FIRST_JOBS entry. Each is
# Job-First: the Manager (Shell-on) and 1 Specialist (fail-closed boxes). Its preview is the app's own sample output,
# marked so: nothing runs off the hub for it, and no planned agent is stored (no table).
ROLE_PACKS = {
    pack["id"]: dict(pack, capabilities=default_capabilities("worker", pack["title"])) for pack in (
        {"id": "client-emails", "title": "Client emails", "first_job_id": "Client emails", "instructions":
            "Read the client emails and write a reply to each as a draft for the owner to approve."},
        {"id": "invoices", "title": "Invoices and payments", "first_job_id": "Invoices", "instructions":
            "Check which invoices are paid and which are late, and write each reminder as a draft for the owner "
            "to approve."},
        {"id": "quotes", "title": "Quotes and orders", "first_job_id": "Quotes and orders", "instructions":
            "Read the requests for quotes and the orders, and write each answer as a draft for the owner to approve."},
        {"id": "sales", "title": "Sales follow-up", "first_job_id": "Sales follow-up", "instructions":
            "Find the clients who wait for an answer or a call, and write each message as a draft for the owner to "
            "approve."},
    )
}
BLUEPRINT_SPECIALISTS = (("client-emails", "mara", "Mara"), ("invoices", "leo", "Leo"), ("quotes", "noa", "Noa"),
                         ("sales", "hugo", "Hugo"))
SAMPLE_PREVIEW = {"kind": "sample_output", "label": "sample output", "runs": "none"}


def compose_role_packs(pack_ids):
    """One Specialist from several Role Packs: the first pack's title and first job, the instructions in order, and
    only the boxes that every pack gives (fail closed)."""
    packs = [ROLE_PACKS.get(p) if isinstance(p, str) else None for p in pack_ids or ()]
    if not packs or None in packs:
        raise CanvasError("unknown_role_pack", "Unknown role pack.")
    return {"id": "+".join(p["id"] for p in packs), "title": packs[0]["title"],
            "first_job_id": packs[0]["first_job_id"],
            "instructions": " ".join(p["instructions"] for p in packs),
            "capabilities": [c for c in packs[0]["capabilities"] if all(c in p["capabilities"] for p in packs)]}


def blueprints():
    """The Day-0 Workflow Blueprints, in the app's order (new copies)."""
    out = []
    for bid, sid, name in BLUEPRINT_SPECIALISTS:
        pack = compose_role_packs([bid])
        out.append({
            "blueprint_id": bid,
            "first_job_id": pack["first_job_id"],
            "role_packs": [bid],
            "nodes": [
                _node("manager", "Nova", "manager", "Fleet Manager",
                      "Plan the work, check it, and take what needs the owner up to them.", capabilities=("shell", "web")),
                _node(sid, name, "worker", pack["title"], pack["instructions"], reports_to="manager",
                      capabilities=pack["capabilities"]),
            ],
            "preview": dict(SAMPLE_PREVIEW),
        })
    return out


def blueprint(blueprint_id):
    return next((b for b in blueprints() if b["blueprint_id"] == blueprint_id), None)


def _first_job_ops(ops):
    """While the first job runs, an added agent gets no box beyond its fail-closed default (model output cannot turn
    the Shell box on); a copy, so the card shows what is checked."""
    out = []
    for op in ops:
        if isinstance(op, dict) and op.get("op") == "add_agent" and isinstance(op.get("capabilities"), list):
            allowed = default_capabilities("worker", op.get("title"))
            op = dict(op, capabilities=[c for c in op["capabilities"] if c in allowed])
        out.append(op)
    return out


def _first_job_check(before, preview):
    """While the first job runs, a card may add only 1 Specialist: a worker under the Manager, beside the Manager
    alone. A card that adds no agent (rename, remove, invite) stays open, also on a bigger live team."""
    known = {n["id"] for n in before}
    manager_id = next(n["id"] for n in preview if n["role"] == "manager")
    added = [n for n in preview if n["id"] not in known]
    others = [n for n in preview if n["role"] != "manager"]
    if added and (len(others) > FIRST_JOB_AGENTS - 1 or
                  any(n["role"] != "worker" or (n["reports_to"] or manager_id) != manager_id for n in added)):
        raise CanvasError("first_job_team", f"At most {FIRST_JOB_AGENTS} agents per company canvas.")


def _lookup(by_id, nid):
    """The node with id `nid`, or None for a missing or non-text id (an unhashable id must never raise TypeError)."""
    return by_id.get(nid) if isinstance(nid, str) else None


def template_by_id(template_id):
    for tpl in starter_templates():
        if tpl["id"] == template_id:
            return tpl
    return None


def _valid_point(pt):
    if pt is None:
        return None
    if not isinstance(pt, dict) or "x" not in pt or "y" not in pt:
        raise CanvasError("invalid_coordinate", "Position must be {x, y} or null.")
    x, y = pt["x"], pt["y"]
    if isinstance(x, bool) or isinstance(y, bool) or not isinstance(x, (int, float)) or not isinstance(y, (int, float)):
        raise CanvasError("invalid_coordinate", "Position coordinates must be finite numbers.")
    # The bound comes first: math.isfinite() raises OverflowError for a JSON integer too large for a float.
    if abs(x) > COORDINATE_LIMIT or abs(y) > COORDINATE_LIMIT or not (math.isfinite(x) and math.isfinite(y)):
        raise CanvasError("invalid_coordinate", "Position coordinates are out of bounds.")
    return {"x": float(x), "y": float(y)}


def _normalize_node(raw):
    if not isinstance(raw, dict):
        raise CanvasError("invalid_node", "Each node must be an object.")
    nid = raw.get("id")
    if not isinstance(nid, str) or not AGENT_ID_RE.fullmatch(nid) or nid in RESERVED_IDS:
        raise CanvasError("invalid_agent_id", f"Invalid agent id {nid!r}.")
    role = raw.get("role")
    if not isinstance(role, str) or role not in ROLES:
        raise CanvasError("invalid_role", f"Invalid role {role!r}.")
    display_name = str(raw.get("display_name") or "").strip()
    title = str(raw.get("title") or "").strip()
    if not display_name or len(display_name) > 60:
        raise CanvasError("empty_display_name", "Display name must be 1 to 60 characters.")
    if not title or len(title) > 80:
        raise CanvasError("empty_title", "Role title must be 1 to 80 characters.")
    instructions = str(raw.get("instructions") or "").strip()[:2000]
    caps_raw = raw.get("capabilities")
    if caps_raw is None:
        caps = default_capabilities(role, title)
    elif isinstance(caps_raw, list) and all(isinstance(c, str) and c in CAPABILITIES for c in caps_raw):
        caps = list(dict.fromkeys(caps_raw))
    else:
        raise CanvasError("invalid_capabilities", "Capabilities must be a subset of shell, web, browser.")
    pos = _valid_point(raw.get("position"))
    invited = raw.get("invited_email")
    if invited is not None:
        if role == "manager":
            raise CanvasError("manager_cannot_invite_human", "The Manager cannot take a human placeholder (V5-M4).")
        invited = valid_email(invited)
        if invited is None:
            raise CanvasError("invalid_email", "Enter a valid work email address.")
    reports_to = raw.get("reports_to")
    if role == "manager":
        reports_to = None
    elif reports_to is not None and not isinstance(reports_to, str):
        raise CanvasError("invalid_parent", "reports_to must be an agent id.")
    return {
        "id": nid,
        "display_name": display_name,
        "role": role,
        "title": title,
        "instructions": instructions,
        "reports_to": reports_to,
        "capabilities": caps,
        "position": pos,
        "invited_email": invited,
    }


def _has_cycle(by_id, start_id, proposed_parent):
    cur = proposed_parent
    seen = {start_id}
    while cur is not None:
        if cur in seen:
            return True
        seen.add(cur)
        parent = by_id.get(cur)
        cur = parent["reports_to"] if parent else None
    return False


def _normalize_canvas(nodes):
    """Normalize `nodes` and check the canvas shape: a list within capacity, unique ids, and exactly one Manager.
    Returns (working nodes, nodes by id, the Manager's id). An empty canvas has no Manager and is refused cleanly."""
    if not isinstance(nodes, list) or len(nodes) > MAX_NODES:
        raise CanvasError("invalid_nodes", "Nodes must be a list within capacity.")
    working = [_normalize_node(n) for n in nodes]
    by_id = {}
    managers = []
    for n in working:
        if n["id"] in by_id:
            raise CanvasError("duplicate_agent_id", f"Duplicate agent id {n['id']!r}.")
        by_id[n["id"]] = n
        if n["role"] == "manager":
            managers.append(n["id"])
    if len(managers) != 1:
        raise CanvasError("missing_manager", "A company canvas must have exactly one Manager.")
    return working, by_id, managers[0]


def apply_operations(nodes, operations):
    """Atomically validate and apply a list of typed `CanvasOperation`s to `nodes`. Returns a new node list."""
    if not isinstance(nodes, list) or len(nodes) > MAX_NODES:
        raise CanvasError("invalid_nodes", "Nodes must be a list within capacity.")
    if not isinstance(operations, list) or len(operations) > MAX_OPS_PER_CARD:
        raise CanvasError("too_many_operations", f"At most {MAX_OPS_PER_CARD} operations per card.")

    working, by_id, manager_id = _normalize_canvas(nodes)

    for op in operations:
        if not isinstance(op, dict) or not isinstance(op.get("op"), str):
            raise CanvasError("invalid_operation", "Each operation must be an object with an op name.")
        kind = op["op"]
        if kind == "add_agent":
            if len(working) >= MAX_NODES:
                raise CanvasError("team_full", f"At most {MAX_NODES} agents per company canvas.")
            nid = op.get("id")
            if not isinstance(nid, str) or not AGENT_ID_RE.fullmatch(nid) or nid in RESERVED_IDS:
                raise CanvasError("invalid_agent_id", f"Invalid agent id {nid!r}.")
            if nid in by_id:
                raise CanvasError("duplicate_agent_id", f"Agent {nid!r} already exists.")
            role = op.get("role")
            if role not in ("lead", "worker"):
                raise CanvasError("invalid_role", "New agents must have role lead or worker.")
            parent_id = op.get("reports_to") or manager_id
            parent = _lookup(by_id, parent_id)
            if parent is None or parent["role"] not in ("manager", "lead"):
                raise CanvasError("invalid_parent", f"Parent {parent_id!r} must be the Manager or a Lead.")
            node = _normalize_node({
                "id": nid,
                "display_name": op.get("display_name"),
                "role": role,
                "title": op.get("title"),
                "instructions": op.get("instructions", ""),
                "reports_to": parent_id,
                "capabilities": op.get("capabilities"),       # None: fail-closed default_capabilities()
                "position": op.get("position"),
            })
            if "browser" in node["capabilities"] and "shell" not in node["capabilities"]:
                raise CanvasError("browser_shell_off", "The Browser box needs the Shell box on (D2).")
            working.append(node)
            by_id[nid] = node

        elif kind == "update_details":
            nid = op.get("id")
            node = _lookup(by_id, nid)
            if node is None:
                raise CanvasError("agent_not_found", f"Agent {nid!r} was not found.")
            if "display_name" in op and op["display_name"] is not None:
                val = str(op["display_name"]).strip()
                if not val or len(val) > 60:
                    raise CanvasError("empty_display_name", "Display name must be 1 to 60 characters.")
                node["display_name"] = val
            if "title" in op and op["title"] is not None:
                val = str(op["title"]).strip()
                if not val or len(val) > 80:
                    raise CanvasError("empty_title", "Role title must be 1 to 80 characters.")
                node["title"] = val
            if "instructions" in op and op["instructions"] is not None:
                node["instructions"] = str(op["instructions"]).strip()[:2000]

        elif kind == "remove_agent":
            nid = op.get("id")
            node = _lookup(by_id, nid)
            if node is None:
                raise CanvasError("agent_not_found", f"Agent {nid!r} was not found.")
            if node["role"] == "manager":
                raise CanvasError("cannot_remove_manager", "The Manager cannot be removed.")
            fallback_parent = node["reports_to"] or manager_id
            for other in working:
                if other["reports_to"] == nid:
                    other["reports_to"] = fallback_parent
            working = [n for n in working if n["id"] != nid]
            del by_id[nid]

        elif kind == "reparent_agent":
            nid = op.get("id")
            target_parent = op.get("reports_to")
            node = _lookup(by_id, nid)
            if node is None:
                raise CanvasError("agent_not_found", f"Agent {nid!r} was not found.")
            if node["role"] == "manager":
                raise CanvasError("cannot_reparent_manager", "The Manager stays at the root of the company.")
            parent = _lookup(by_id, target_parent)
            if parent is None or parent["role"] not in ("manager", "lead"):
                raise CanvasError("invalid_parent", f"Parent {target_parent!r} must be the Manager or a Lead.")
            if _has_cycle(by_id, nid, target_parent):
                raise CanvasError("reparent_cycle", "That reporting change would create a cycle.")
            node["reports_to"] = target_parent

        elif kind == "move_agent":
            nid = op.get("id")
            node = _lookup(by_id, nid)
            if node is None:
                raise CanvasError("agent_not_found", f"Agent {nid!r} was not found.")
            node["position"] = _valid_point(op.get("position"))

        elif kind == "invite_human":
            nid = op.get("agent_id")
            node = _lookup(by_id, nid)
            if node is None:
                raise CanvasError("agent_not_found", f"Agent {nid!r} was not found.")
            if node["role"] == "manager":
                raise CanvasError("manager_cannot_invite_human", "The Manager cannot take a human placeholder (V5-M4).")
            email = valid_email(op.get("email"))
            if email is None:
                raise CanvasError("invalid_email", "Enter a valid work email address.")
            node["invited_email"] = email

        elif kind == "clear_human_invite":
            nid = op.get("agent_id")
            node = _lookup(by_id, nid)
            if node is None:
                raise CanvasError("agent_not_found", f"Agent {nid!r} was not found.")
            node["invited_email"] = None

        else:
            raise CanvasError("unknown_operation", f"Unsupported canvas operation {kind!r}.")

    return working


def validate_cards(cards, current_nodes, first_job=False):
    """Validate proposed `CanvasDecisionCard`s against `current_nodes`; raises CanvasError if any card is invalid.
    first_job (hub first_jobs_open): each card also holds the Job-First team, Manager + 1 Specialist (hub side only)."""
    if not isinstance(cards, list) or len(cards) > MAX_CARDS:
        raise CanvasError("invalid_cards", f"At most {MAX_CARDS} decision cards per turn.")
    validated = []
    seen_ids = set()
    for idx, raw in enumerate(cards):
        if not isinstance(raw, dict):
            raise CanvasError("invalid_card", "Each decision card must be an object.")
        cid = str(raw.get("id") or f"card-{idx + 1}").strip()[:48]
        if not cid or cid in seen_ids:
            cid = f"card-{idx + 1}"
        seen_ids.add(cid)
        prompt = str(raw.get("prompt") or "").strip()[:240]
        if not prompt:
            raise CanvasError("empty_card_prompt", "Each decision card must explain its change.")
        ops = raw.get("operations")
        if not isinstance(ops, list) or not ops:
            raise CanvasError("empty_card_operations", "Each decision card needs at least one operation.")
        if first_job:
            ops = _first_job_ops(ops)
        preview = apply_operations(current_nodes, ops)
        if first_job:
            _first_job_check(_normalize_canvas(current_nodes)[0], preview)
        validated.append({
            "id": cid,
            "prompt": prompt,
            "accept_label": str(raw.get("accept_label") or "Apply").strip()[:32] or "Apply",
            "skip_label": str(raw.get("skip_label") or "Skip").strip()[:32] or "Skip",
            "operations": ops,
            "status": "pending",
            "preview_count": len(preview),
        })
    return validated


def parse_model_proposal(raw_text, current_nodes, first_job=False):
    """Parse and strictly validate a `<canvas_proposal>{...}</canvas_proposal>` block emitted by a Manager turn.

    Any invalid operation or rule violation (deleting Manager, Manager human invite, cycle, secret leak) causes the
    unsafe card to be rejected rather than silently shown to the owner.
    """
    if not isinstance(raw_text, str):
        raise CanvasError("invalid_model_output", "Model output must be text.")
    if looks_like_secret(raw_text):
        raise CanvasError("looks_like_secret", "Blocked response containing what looks like a secret.")
    match = PROPOSAL_TAG_RE.search(raw_text)
    if match:
        reply = (raw_text[:match.start()] + raw_text[match.end():]).strip()
        payload_text = match.group(1)
    else:
        reply, payload_text = "", raw_text.strip()
    try:
        payload = json.loads(payload_text)
    except ValueError:
        raise CanvasError("malformed_proposal", "Proposal block is not valid JSON.") from None
    except RecursionError:              # deeply nested JSON from a model must not become an HTTP 500
        raise CanvasError("malformed_proposal", "Proposal block is nested too deeply.") from None
    if not isinstance(payload, dict):
        raise CanvasError("malformed_proposal", "Proposal JSON must be an object.")
    if not reply:
        reply = str(payload.get("reply") or "").strip()[:1200]
    raw_cards = payload.get("cards")
    if raw_cards is None and isinstance(payload.get("operations"), list):
        raw_cards = [{
            "id": "card-1",
            "prompt": str(payload.get("prompt") or "Apply proposed team update"),
            "accept_label": str(payload.get("accept_label") or "Apply"),
            "skip_label": str(payload.get("skip_label") or "Skip"),
            "operations": payload["operations"],
        }]
    cards = validate_cards(raw_cards or [], current_nodes, first_job)
    return {"reply": reply, "cards": cards}


def _slug_id(title, taken):
    base = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")[:24] or "agent"
    if not base[0].isalpha():
        base = "a_" + base[:22]
    if base in RESERVED_IDS:
        base = base + "_agent"
    candidate = base
    n = 2
    while candidate in taken or candidate in RESERVED_IDS:
        suffix = f"_{n}"
        candidate = base[:32 - len(suffix)] + suffix
        n += 1
    return candidate


def _display_from_title(title):
    words = [w for w in re.split(r"\s+", title.strip()) if w]
    return " ".join(w[:1].upper() + w[1:] for w in words)[:40] or "Teammate"


def _find_node(nodes, text):
    low = text.lower()
    for n in nodes:
        if n["id"].lower() == low or n["display_name"].lower() == low or n["title"].lower() == low:
            return n
    for n in nodes:
        if re.search(rf"\b{re.escape(n['id'].lower())}\b", low) or re.search(rf"\b{re.escape(n['display_name'].lower())}\b", low):
            return n
    return None


def propose_turn(message, current_nodes, company_name="", model_output=None, website=None, first_job=False):
    """Produce validated `CanvasDecisionCard` proposals for one assistant chat turn (proposal-only, zero mutations).
    first_job: the hub's first_jobs_open(), which the caller passes with the live team as current_nodes."""
    if not isinstance(message, str) or not message.strip():
        raise CanvasError("empty_message", "Write a short instruction for your team.")
    if len(message) > MAX_MESSAGE_LEN:
        raise CanvasError("message_too_long", f"Message must be at most {MAX_MESSAGE_LEN} characters.")
    if looks_like_secret(message):
        raise CanvasError(
            "looks_like_secret",
            "That looks like a secret or API key. Keep keys out of chat — add them safely in Settings › Secrets.",
        )

    # An empty, Manager-less or malformed canvas is refused here as a typed CanvasError (HTTP 400), never an IndexError.
    normalized_nodes, _by_id, manager_id = _normalize_canvas(current_nodes)
    website_info = None
    if website:
        website_info = {"url": safe_website_url(website), "source": "untrusted_website_data", "requires_owner_preview": True}

    if model_output is not None:
        parsed = parse_model_proposal(model_output, normalized_nodes, first_job)
        out = {"reply": parsed["reply"], "cards": parsed["cards"]}
        if website_info:
            out["website"] = website_info
        return out

    text = " ".join(message.strip().split())
    low = text.lower()
    taken = {n["id"] for n in normalized_nodes}
    manager = _by_id[manager_id]

    # 1. Invite human by work email to an existing worker/lead node (`V5-M4`: never Manager).
    m_email = re.search(r"([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", text)
    if m_email and any(w in low for w in ("invite", "human", "teammate", "colleague", "manage")):
        email = valid_email(m_email.group(1))
        target = _find_node(normalized_nodes, text.replace(m_email.group(1), ""))
        if target is None:
            target = next((n for n in normalized_nodes if n["role"] != "manager"), None)
        if target is None or target["role"] == "manager":
            return {
                "reply": "Human collaborators join a department lead or worker branch rather than the Fleet Manager. Pick a team branch to invite them to.",
                "cards": [],
                **({"website": website_info} if website_info else {}),
            }
        ops = [{"op": "invite_human", "agent_id": target["id"], "email": email}]
        cards = validate_cards([{
            "id": "invite-1",
            "prompt": f"Invite {email} to collaborate on {target['display_name']} ({target['title']}) via Founderizer Business",
            "accept_label": "Add invite",
            "skip_label": "Skip",
            "operations": ops,
        }], normalized_nodes)
        return {
            "reply": f"Ready to add a Founderizer Business placeholder for {email} on {target['display_name']}. They will choose their own name when they join.",
            "cards": cards,
            **({"website": website_info} if website_info else {}),
        }

    # 2. Remove an agent (confirm via card, never Manager).
    m_rem = re.match(r"^(?:remove|delete|drop)\s+(?:the\s+)?(.+)$", text, re.IGNORECASE)
    if m_rem:
        target = _find_node(normalized_nodes, m_rem.group(1))
        if target is None:
            return {"reply": f"I could not find {m_rem.group(1).strip()} on the canvas.", "cards": [],
                    **({"website": website_info} if website_info else {})}
        if target["role"] == "manager":
            return {"reply": f"{target['display_name']} is the Fleet Manager and stays at the root of the company.", "cards": [],
                    **({"website": website_info} if website_info else {})}
        ops = [{"op": "remove_agent", "id": target["id"]}]
        cards = validate_cards([{
            "id": "remove-1",
            "prompt": f"Remove {target['display_name']} ({target['title']}) from the canvas",
            "accept_label": "Remove",
            "skip_label": "Keep",
            "operations": ops,
        }], normalized_nodes)
        return {
            "reply": f"Confirm below to remove {target['display_name']} from the company canvas.",
            "cards": cards,
            **({"website": website_info} if website_info else {}),
        }

    # 3. Add a new agent or lead (optionally specifying "reporting to <parent>").
    m_add = re.match(
        r"^(?:add|create|hire)\s+(?:a|an)?\s*(.+?)(?:\s+(?:reporting to|under)\s+([A-Za-z0-9 _-]+))?$",
        text, re.IGNORECASE,
    )
    if m_add:
        raw_role = m_add.group(1).strip().rstrip(".")
        parent_hint = (m_add.group(2) or "").strip()
        is_lead = bool(re.search(r"\b(?:lead|head|director|vp)\b", raw_role, re.IGNORECASE))
        role = "lead" if is_lead and not first_job else "worker"
        parent = _find_node(normalized_nodes, parent_hint) if parent_hint else manager
        if first_job or parent is None or parent["role"] not in ("manager", "lead"):
            parent = manager
        title = _display_from_title(raw_role)
        nid = _slug_id(title, taken)
        caps = default_capabilities(role, title)
        ops = [{
            "op": "add_agent",
            "id": nid,
            "display_name": title.split()[0],
            "role": role,
            "title": title,
            "instructions": f"Own {title.lower()} work for {company_name or 'the company'} and keep updates crisp.",
            "reports_to": parent["id"],
            "capabilities": caps,
        }]
        cards = validate_cards([{
            "id": "add-1",
            "prompt": f"Add {title} ({role}) reporting to {parent['display_name']}",
            "accept_label": "Add to team",
            "skip_label": "Skip",
            "operations": ops,
        }], normalized_nodes, first_job)
        return {
            "reply": f"I drafted {title} under {parent['display_name']}. Apply the card to place them on your canvas.",
            "cards": cards,
            **({"website": website_info} if website_info else {}),
        }

    # 4. Fallback guidance (no unsolicited mutations).
    return {
        "reply": (
            f"Tell me how you want to shape {company_name or 'your team'} — for example: "
            "\"Add a Sales Lead\", \"Add a Support Specialist under Marco\", "
            "\"Invite ana@costastudio.com to Marco\", or \"Remove Iris\"."
        ),
        "cards": [],
        **({"website": website_info} if website_info else {}),
    }


def team_to_canvas_nodes(team):
    """Project a live `team.json` dict into `CanvasNode` dicts for proposal validation."""
    out = []
    agents_map = team.get("agents") if isinstance(team, dict) else None
    if not isinstance(agents_map, dict):
        return out
    for name, conf in agents_map.items():
        if not isinstance(name, str) or not isinstance(conf, dict):
            continue
        role = conf.get("role") if isinstance(conf.get("role"), str) and conf.get("role") in ROLES else "worker"
        # A faithful projection of the live team, not a new default: the hub reads an agent without a `can` list as
        # Shell-on (only a list without "shell" is Shell-off), so the preview shows the same.
        caps = conf.get("can") if isinstance(conf.get("can"), list) else ["shell", "web"]
        caps = list(dict.fromkeys(c for c in caps if isinstance(c, str) and c in CAPABILITIES))
        out.append({
            "id": name,
            "display_name": name.capitalize(),
            "role": role,
            "title": str(conf.get("title") or role.capitalize())[:80],
            "instructions": "",
            "reports_to": None if role == "manager" else (conf.get("reports_to") or None),
            "capabilities": caps,
            "position": None,
            "invited_email": None,
        })
    return out
