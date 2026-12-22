"""Founderizer Cloud: the owner's recovery and the reclaim policy, the hub's side (Backlog B-50, Cloud B3, owner
direction OM-2357). Pure: no file, no process and no clock of its own. hubsetup.py reads and writes the record as root
(cloud_recovery_* there), and the hub reads it for GET /ui/state and /ui/stream (cloud_reclaim_view in hub/vault_sync).

The levels of recovery:

- Level 1: a second enrolled owner device signs a new owner key set. It waits OWNER_CHANGE_DELAY of counted time,
  shown on every owner device, and any owner device's signed cancel ends it.
- Level 2: the offline recovery key signs a new owner key set. The hub keeps only its PUBLIC half,
  `recovery_sign_p256_pub`, in the central vault's copy (hubsetup.CENTRAL_RECOVERY_SIGN), and this record pins that
  key's SHA-256. The verifier reads the key from that copy, never from the statement: a statement that carries a key
  of its own is refused. A Level 2 statement takes effect at once, ends whatever is pending, and when an owner device
  cancelled something since the last change of the owner key set (a stolen device can cancel), it opens a dispute,
  which the state shows until the owner's next change.
- Level 3: the operator's `cloud-reclaim` (hubsetup.cloud_reclaim), as `reclaim_policy` allows it: "delayed_7d" (the
  default) waits RECLAIM_DELAY of counted time, which any owner device's cancel ends; "disabled" refuses it;
  "immediate" runs it at once, and only on a hub of the beta (hubsetup.CLOUD_BETA).

A change of reclaim_policy or of the recovery key: a statement that an owner key signs. Co-signed by a second owner key
it takes effect at once; signed by one it waits OWNER_CHANGE_DELAY, shown on every owner device, as Level 1 does.

Counted time: the elapsed seconds that root's maintenance counted while the hub's machine ran (tick), by the boot's id
and its monotonic clock, kept on disk at each tick. A restart keeps what was counted; the time that the machine was off
and any move of the wall clock count nothing, so neither a stopped hub nor a clock put forward shortens a countdown.

Each change that the record takes is one entry of its audit chain (`seq`, `hash`), and every statement names the
record's `restore_epoch`, which each change of the owner key set moves on, and its `revision`, the audit's `seq` (the
checkpoint's `last_seq`), which every statement that the record takes moves on, a cancel too: a statement of an earlier
epoch or revision is refused, so none is taken twice, and none signed before a newer change takes effect after it.

What decides a pending change is checked again when it is due (complete): the reclaim policy and the beta for a
reclaim, and for a recovery or a policy change the owner key set it was asked under, its signer and the recovery key's
pin; a change that no longer holds ends as superseded, with an audit entry. A co-signed policy change ends a pending
policy change, and a pending reclaim that the new policy refuses, at once.

The record cannot be lost, edited or rolled back unseen: root keeps an anchor in the central vault's folder (anchored),
the SHA-256 of the record's one committed text, and a write stages its new text there first (unfinished), so a write
that stopped is finished from that copy. No record and no anchor is a first start (the defaults); a record that is not
the anchor's committed text, an older one too, or no record beside an anchor, stops every step.
`applying` is the record's journal: the effect that root carries out next, written before it, so that a step that
stopped half way is carried out again whole at the next run before anything else. A client pins (v, fleet,
Hub-Owner-CA SPKI, owner_key_set, reclaim_policy, restore_epoch) and the audit's (last_seq, last_hash,
checkpoint_sig); client_check is the reference of its fork, rollback, stale, foreign-fleet and resync checks.
"""

import base64
import hashlib
import hmac
import json
import math
import re

import vault

POLICIES = ("delayed_7d", "disabled", "immediate")
DEFAULT_POLICY = "delayed_7d"           # the GA default (OM-2357)
RECLAIM_DELAY = 7 * 86400               # counted seconds of a delayed_7d reclaim
# Counted seconds of a Level 1 recovery and of a policy or recovery-key change that one owner key signed. A choice for
# Felix and Miguel (T-13713): 72 hours.
OWNER_CHANGE_DELAY = 72 * 3600
STATEMENT_LIFE = 86400                  # a statement older than this, by the hub's clock, is refused
STATEMENT_AHEAD = 300                   # and one dated more than this ahead of it
BINDING_LIFE = 3600                     # an owner certificate's binding (owner_cert_binding) older than this is refused
USED_MOST = 64                          # digests of taken statements that the record keeps (the revision ends the rest)
CANCELS_MOST = 64
KEEP_MOST = 16                          # owner certificates that a recovery statement keeps (keep_tbs)
REVOKE_MOST = 64                        # certificates that the operator's reclaim names (--revoke-tbs)
KEPT_MOST = 64                          # certificates that a recovery kept, its keep_tbs and their renewals (kept)
CERT_MOST = 8192                        # characters of the reclaim's certificate that the journal keeps
CSR_MOST = 8192                         # characters of the reclaim's CSR
NESTING_MOST = 16                       # levels of nesting of a statement, an inbox file or the record
STATE_MOST = 60000                      # bytes of the record's text: under hubsetup.CLOUD_FILE_MOST, which reads it
AUDIT_KEEP = 32                         # entries of the chain that the record keeps; seq and hash go on
CHECKPOINT_EVERY = 3600                 # the hub signs its checkpoint again at least once an hour
CHECKPOINT_STALE = 3 * 3600             # a client takes no checkpoint issued longer ago than this
OWNER_KEYS_MOST = vault.OWNER_KEYS
FLEET = re.compile(r"[0-9a-f]{16}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}\Z")
PENDING_ID = re.compile(r"[0-9a-f]{16}\Z")
BOOT = re.compile(r"[0-9a-f-]{1,64}\Z")
VERSION = 1
DELAYS = {"reclaim": RECLAIM_DELAY, "recovery": OWNER_CHANGE_DELAY, "policy": OWNER_CHANGE_DELAY}
LEVELS = {"reclaim": 3, "recovery": 1, "policy": 0}
P256_SPKI_HEAD = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

_BASE = ("v", "kind", "fleet", "at", "nonce", "restore_epoch", "revision")
FIELDS = {"cloud-recovery-cancel": {*_BASE, "pending"},
          "cloud-recovery": {*_BASE, "level", "owner_keys", "keep_tbs"},
          "cloud-policy": {*_BASE, "reclaim_policy", "recovery_sign_p256_pub"}}
# The binding of an owner certificate to the owner key that asked for it (POST /ui/cloud/certs/enroll role=owner,
# owner_cert_binding): the SHA-256 of the CSR's SubjectPublicKeyInfo (DER), signed by an owner key of now.
BINDING_KIND = "cloud-owner-cert"
BINDING_FIELDS = {"v", "kind", "fleet", "spki_sha256", "at", "nonce"}
STATE_KEYS = {"v", "fleet", "reclaim_policy", "recovery_sign_p256_pub_sha256", "restore_epoch", "pending", "cancels",
              "dispute", "used", "audit", "applying", "kept"}
PENDING_KEYS = {"id", "kind", "level", "requested", "required", "elapsed", "boot", "mono", "ticked", "digest",
                "payload"}


class Refused(ValueError):
    """A statement or a request that the record does not take, and nothing changed."""


class Unchecked(Refused):
    """OpenSSL, the second check of an owner signature, could not be asked: nothing changed, ask again."""


def canonical(value):
    return vault.canonical(value)


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def key_hash(text):
    """The name of a public key: the SHA-256 of its 65 bytes (vault.key_hash)."""
    return vault.key_hash(text)


def p256_key(text, what="key"):
    """text when it is the base64 of a 65-byte P-256 point of the curve (vault.owner_key), else Refused."""
    try:
        vault.owner_key(text)
    except (ValueError, TypeError):
        raise Refused(f"{what} is not the base64 of a P-256 public key of the curve") from None
    return text


def owner_key_set(keys):
    """A list of 1 to OWNER_KEYS_MOST distinct owner keys, each checked, in its order."""
    if not isinstance(keys, list) or not 1 <= len(keys) <= OWNER_KEYS_MOST or len(set(map(str, keys))) != len(keys):
        raise Refused(f"owner_keys lists 1 to {OWNER_KEYS_MOST} different owner keys")
    return [p256_key(k, "each of owner_keys") for k in keys]


def key_set_sha256(keys):
    """The pin of an owner key set: the SHA-256 of its keys' hashes, sorted, with commas."""
    return hashlib.sha256(",".join(sorted(key_hash(k) for k in keys)).encode()).hexdigest()


# ---------------------------------------------------------------- the record

def genesis(fleet):
    return hashlib.sha256(f"founderizer-cloud-recovery:{fleet}".encode()).hexdigest()


def new_state(fleet):
    if not isinstance(fleet, str) or not FLEET.fullmatch(fleet):
        raise Refused("fleet is a fleet id: 16 lowercase hex characters")
    return {"v": VERSION, "fleet": fleet, "reclaim_policy": DEFAULT_POLICY, "recovery_sign_p256_pub_sha256": None,
            "restore_epoch": 0, "pending": None, "cancels": [], "dispute": None, "used": [],
            "audit": {"seq": 0, "hash": genesis(fleet), "log": []}, "applying": None, "kept": []}


def _int(value, low=0):
    return type(value) is int and value >= low


def nesting(text):
    """The deepest nesting of [ and { in a JSON text, outside its strings."""
    depth = most = 0
    quoted = escaped = False
    for ch in text:
        if quoted:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
        elif ch in "[{":
            depth += 1
            most = max(most, depth)
        elif ch in "]}":
            depth -= 1
    return most


def loads(text, what):
    """JSON of `text`, with no key twice and at most NESTING_MOST levels, so that no deep text reaches the parser's
    recursion; Refused otherwise."""
    if not isinstance(text, str):
        raise Refused(f"{what} is not a text")
    if nesting(text) > NESTING_MOST:
        raise Refused(f"{what} is nested deeper than {NESTING_MOST} levels")
    try:
        return json.loads(text, object_pairs_hook=_once)
    except (ValueError, RecursionError):
        raise Refused(f"{what} is not JSON") from None


def _hex64(value):
    return isinstance(value, str) and HEX64.fullmatch(value) is not None


def tbs_list(value, low, what="keep_tbs"):
    """A sorted list of low to KEEP_MOST distinct tbsCertificate SHA-256 values; Refused otherwise."""
    if not isinstance(value, list) or not low <= len(value) <= KEEP_MOST or not all(map(_hex64, value)) or \
            len(set(value)) != len(value):
        raise Refused(f"{what} lists {low} to {KEEP_MOST} different certificate SHA-256 values, in lowercase hex")
    return sorted(value)


def reclaim_payload(p):
    """The operator's reclaim as the record keeps it: {csr_pem, owner_key, owner_key_sha256, revoke}; Refused
    otherwise."""
    if not isinstance(p, dict) or set(p) != {"csr_pem", "owner_key", "owner_key_sha256", "revoke"} or \
            not isinstance(p["csr_pem"], str) or not 0 < len(p["csr_pem"]) <= CSR_MOST or \
            not _hex64(p["owner_key_sha256"]) or not isinstance(p["revoke"], list) or \
            len(p["revoke"]) > REVOKE_MOST or not all(map(_hex64, p["revoke"])):
        raise Refused("the reclaim is {csr_pem, owner_key, owner_key_sha256, revoke}: a CSR of at most "
                      f"{CSR_MOST} characters, a key, a SHA-256 and at most {REVOKE_MOST} certificate SHA-256 values")
    p256_key(p["owner_key"], "the reclaim's owner_key")
    return p


def _policy_payload(p, extra=()):
    if not isinstance(p, dict) or set(p) != {"reclaim_policy", "recovery_sign_p256_pub", *extra} or \
            p["reclaim_policy"] not in POLICIES:
        raise Refused("a policy change is {reclaim_policy, recovery_sign_p256_pub}")
    if p["recovery_sign_p256_pub"] is not None:
        p256_key(p["recovery_sign_p256_pub"], "recovery_sign_p256_pub")


def _payload(kind, p):
    """Refused when the payload of a pending change of `kind` is not the one that take or request_reclaim makes."""
    if kind == "reclaim":
        reclaim_payload(p)
    elif kind == "recovery":
        if not isinstance(p, dict) or set(p) != {"owner_keys", "by", "keep_tbs", "basis"} or \
                not _hex64(p["by"]) or not _hex64(p["basis"]):
            raise Refused("a pending recovery is {owner_keys, by, keep_tbs, basis}")
        owner_key_set(p["owner_keys"])
        tbs_list(p["keep_tbs"], 1)
    else:
        _policy_payload(p, ("by", "basis"))
        if not _hex64(p["by"]) or not _hex64(p["basis"]):
            raise Refused("a pending policy change names its signer and its owner key set")


RECOVERY_EFFECT = {"owner_keys", "keep_tbs", "basis", "by"}   # by: the Level 1 signer's key hash; None for Level 2
# revoked: true once root read revoked.txt back after this journal's revocation, before its install; only then does a
# run again that finds the new owner key set installed skip the revocation (hubsetup.cloud_recovery_effect)


def _applying(e):
    """Refused when the journal's effect is none that take, complete or a reclaim make."""
    if e is None:
        return
    if isinstance(e, dict) and set(e) in (RECOVERY_EFFECT, RECOVERY_EFFECT | {"revoked"}, RECOVERY_EFFECT - {"by"}) \
            and _hex64(e["basis"]) and (e.get("by") is None or _hex64(e["by"])) and e.get("revoked", True) is True:
        owner_key_set(e["owner_keys"])      # with no "by": a journal of an older hub, which root ends as superseded
        tbs_list(e["keep_tbs"], 1)
    elif isinstance(e, dict) and set(e) == {"policy", "recovery_sign_p256_pub"}:
        _policy_payload({"reclaim_policy": e["policy"], "recovery_sign_p256_pub": e["recovery_sign_p256_pub"]})
    elif isinstance(e, dict) and set(e) == {"reclaim", "immediate", "cert"} and type(e["immediate"]) is bool:
        reclaim_payload(e["reclaim"])
        issued_cert(e["cert"])
    else:
        raise Refused("the recovery record's journal (applying) is no effect that it takes")


def issued_cert(c):
    """None, or the certificate that a reclaim of the journal issued already ({cert_pem, tbs_sha256, cn, not_after}),
    so that a run that carries the journal out again issues no second one; Refused otherwise."""
    if c is None:
        return None
    if not isinstance(c, dict) or set(c) != {"cert_pem", "tbs_sha256", "cn", "not_after"} or \
            not isinstance(c["cert_pem"], str) or not 0 < len(c["cert_pem"]) <= CERT_MOST or \
            not _hex64(c["tbs_sha256"]) or not isinstance(c["cn"], str) or not 0 < len(c["cn"]) <= 64 or \
            not _int(c["not_after"]):
        raise Refused("the journal's certificate is {cert_pem, tbs_sha256, cn, not_after}")
    return c


def kept_list(value):
    """The record's kept: a sorted list of at most KEPT_MOST distinct certificate SHA-256 values; Refused otherwise."""
    if not isinstance(value, list) or len(value) > KEPT_MOST or not all(map(_hex64, value)) or \
            len(set(value)) != len(value) or value != sorted(value):
        raise Refused(f"kept lists at most {KEPT_MOST} different certificate SHA-256 values, sorted")
    return value


def parse_state(text, fleet):
    """The record of `text` (its file's bytes, decoded) for this fleet, each field checked, the fixed countdowns and
    the pending change's payload too; Refused otherwise. None for no text: a hub with no record has the defaults
    (new_state). Whether a missing record is a first start or a loss is anchored's to say."""
    if text is None:
        return new_state(fleet)
    if len(text.encode("utf-8")) > STATE_MOST:
        raise Refused(f"the recovery record is longer than {STATE_MOST} bytes")
    s = loads(text, "the recovery record")
    if not isinstance(s, dict) or set(s) != STATE_KEYS or s["v"] != VERSION or s["fleet"] != fleet:
        raise Refused("the recovery record is not this fleet's record of this version")
    if s["reclaim_policy"] not in POLICIES or not _int(s["restore_epoch"]) or \
            not (s["recovery_sign_p256_pub_sha256"] is None or _hex64(s["recovery_sign_p256_pub_sha256"])):
        raise Refused("the recovery record's policy, epoch or recovery key pin is not one it takes")
    p = s["pending"]
    if p is not None:
        if not isinstance(p, dict) or set(p) != PENDING_KEYS or not isinstance(p["id"], str) or \
                not PENDING_ID.fullmatch(p["id"]) or p["kind"] not in DELAYS or p["level"] != LEVELS[p["kind"]] or \
                type(p["level"]) is not int or p["required"] != DELAYS[p["kind"]] or type(p["required"]) is not int \
                or not _int(p["elapsed"]) or p["elapsed"] > p["required"] or not _int(p["requested"]) or \
                not _int(p["ticked"]) or not isinstance(p["boot"], str) or not BOOT.fullmatch(p["boot"]) or \
                type(p["mono"]) not in (int, float) or not math.isfinite(p["mono"]) or p["mono"] < 0 or \
                not _hex64(p["digest"]):
            raise Refused("the recovery record's pending change is not one it takes")
        _payload(p["kind"], p["payload"])
    a = s["audit"]
    if not isinstance(a, dict) or set(a) != {"seq", "hash", "log"} or not _int(a["seq"]) or \
            not _hex64(a["hash"]) or not isinstance(a["log"], list) or len(a["log"]) > AUDIT_KEEP:
        raise Refused("the recovery record's audit chain is not one it takes")
    if not isinstance(s["cancels"], list) or len(s["cancels"]) > CANCELS_MOST or not isinstance(s["used"], list) \
            or len(s["used"]) > USED_MOST or not all(map(_hex64, s["used"])) or \
            not (s["dispute"] is None or isinstance(s["dispute"], dict)):
        raise Refused("the recovery record's cancels, used digests or dispute are not ones it takes")
    _applying(s["applying"])
    kept_list(s["kept"])
    return s


def anchor_text(fleet, record_text, next_text=None):
    """The anchor that root keeps in the central vault's folder: `sha256`, the SHA-256 of the record's committed text
    (None before the first record), and `next`, the SHA-256 of the text that a write in progress puts in its place
    (None when no write is in progress). A write (hubsetup.cloud_recovery_write) stages the new text, names it in
    `next`, writes the record, and then commits: `sha256` the new text and `next` None, before it says that it is
    done. So the anchor names one committed text, and an old record never passes again (Hugo 2)."""
    return canonical({"v": 1, "fleet": fleet, "sha256": None if record_text is None else digest(record_text),
                      "next": None if next_text is None else digest(next_text)}) + "\n"


def _anchor(anchor, fleet):
    a = loads(anchor, "the recovery record's anchor")
    if not isinstance(a, dict) or set(a) != {"v", "fleet", "sha256", "next"} or a["v"] != 1 or \
            a["fleet"] != fleet or not (a["sha256"] is None or _hex64(a["sha256"])) or \
            not (a["next"] is None or _hex64(a["next"])) or a["sha256"] is None and a["next"] is None:
        raise Refused("the recovery record's anchor is not this fleet's anchor of this version")
    return a


def anchored(record_text, anchor, fleet, settling=False):
    """None when the record `record_text` is the one committed text that the anchor's text `anchor` names. No record and
    no anchor is a first start. Refused otherwise: a lost record, a record with no anchor, one that another text took
    the place of (an edit, a restore of an old copy, the record of before a cancel), or a write that is not finished
    (root's next step finishes it: unfinished). settling: a write in progress passes too, with either of its two texts
    (the hub's reader of kept, which must not take a moment's write as a loss)."""
    if record_text is None and anchor is None:
        return None
    if anchor is None:
        raise Refused("the recovery record has no anchor in the central vault's folder: it was not written by these "
                      "steps, or the anchor was lost")
    a = _anchor(anchor, fleet)
    found = None if record_text is None else digest(record_text)
    if a["next"] is not None:
        if settling and found is not None and found in {a["sha256"], a["next"]}:
            return None
        raise Refused("a write of the recovery record is not finished: root's next step finishes it")
    if record_text is None:
        raise Refused("the recovery record is gone while its anchor is there: it was lost or deleted, so the policy, "
                      "the epoch and the countdown are not known")
    if not hmac.compare_digest(found, a["sha256"]):
        raise Refused("the recovery record is not the one that its anchor names: it was edited or restored from "
                      "another copy")
    return None


def unfinished(record_text, anchor, staged_text, fleet):
    """The staged text that root writes again as the record when a write of it stopped before its commit (the anchor
    names it in `next`), else None. Refused when the anchor names a write whose staged copy is gone or another text,
    or the record is neither the committed text nor the staged one."""
    if anchor is None:
        return None
    a = _anchor(anchor, fleet)
    if a["next"] is None:
        return None
    if staged_text is None or not hmac.compare_digest(digest(staged_text), a["next"]):
        raise Refused("a write of the recovery record stopped, and its staged copy is gone or another text")
    if (None if record_text is None else digest(record_text)) not in {a["sha256"], a["next"]}:
        raise Refused("a write of the recovery record stopped, and the record is neither its text of before nor the "
                      "staged one: it was edited or restored from another copy")
    return staged_text


def _once(pairs):
    found = {}
    for key, value in pairs:
        if key in found:
            raise ValueError(f"the key {key!r} is there twice")
        found[key] = value
    return found


def state_text(state):
    """The record's text: compact, and Refused when it would be longer than STATE_MOST bytes, so that no record is
    written that its reader would refuse."""
    text = json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n"
    if len(text.encode("utf-8")) > STATE_MOST:
        raise Refused(f"the recovery record would be longer than {STATE_MOST} bytes, so it was not written")
    return text


def _audit(state, kind, at, detail):
    """One entry of the chain: hash = SHA-256(previous hash, ":", the entry's canonical text)."""
    a = state["audit"]
    entry = {"seq": a["seq"] + 1, "kind": kind, "at": int(at), "detail": detail, "prev": a["hash"]}
    a["hash"] = hashlib.sha256((a["hash"] + ":" + canonical(entry)).encode("utf-8")).hexdigest()
    a["seq"] = entry["seq"]
    a["log"] = (a["log"] + [dict(entry, hash=a["hash"])])[-AUDIT_KEEP:]


def _copy(state):
    return json.loads(json.dumps(state))


def _new_epoch(state):
    state["restore_epoch"] += 1
    state["cancels"] = []           # the cancels of the epoch before can open no dispute of this one
    state["used"] = []              # each statement names its epoch, so none of before is taken again


# ---------------------------------------------------------------- the policy of a reclaim

def reclaim_decision(policy, beta):
    """"now" or "delay" for the operator's reclaim under `policy`; Refused for "disabled", for "immediate" on a hub
    that is not of the beta, and for a policy that is none of POLICIES."""
    if policy not in POLICIES:
        raise Refused(f"reclaim_policy {policy!r} is none of {', '.join(POLICIES)}")
    if policy == "disabled":
        raise Refused("this fleet's owner turned the operator's reclaim off (reclaim_policy disabled)")
    if policy == "immediate":
        if beta is not True:
            raise Refused("reclaim_policy immediate is for hubs of the beta only, and this hub is not one")
        return "now"
    return "delay"


def _pending(state, kind, level, now, boot, mono, required, dig, payload):
    if state["pending"] is not None:
        raise Refused(f"a {state['pending']['kind']} is pending (id {state['pending']['id']}): it ends first, by its "
                      f"countdown or a cancel")
    _boot(boot)
    pid = hashlib.sha256(f"{state['fleet']}:{state['audit']['hash']}:{dig}".encode()).hexdigest()[:16]
    state["pending"] = {"id": pid, "kind": kind, "level": level, "requested": int(now), "required": int(required),
                        "elapsed": 0, "boot": boot, "mono": float(mono), "ticked": int(now), "digest": dig,
                        "payload": payload}
    _audit(state, f"{kind}_pending", now, {"id": pid, "level": level, "required": int(required), "digest": dig})
    return pid


def _boot(boot):
    if not isinstance(boot, str) or not BOOT.fullmatch(boot):
        raise Refused("boot is the machine's boot id")


def request_reclaim(state, payload, *, beta, now, boot, mono):
    """The operator's reclaim (Level 3) as the record's policy allows it: ("now", record) when it runs at once, after
    which the caller runs it and then reclaimed(); ("delay", record) with the reclaim pending for RECLAIM_DELAY
    counted seconds; Refused otherwise. payload: what the reclaim needs later (reclaim_payload, public values only)."""
    decision = reclaim_decision(state["reclaim_policy"], beta)
    reclaim_payload(payload)
    state = _copy(state)
    if state["pending"] is not None:
        raise Refused(f"a {state['pending']['kind']} is pending (id {state['pending']['id']}): no reclaim starts now")
    dig = hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()
    if decision == "now":
        _audit(state, "reclaim_immediate", now, {"digest": dig})
        return "now", state
    _pending(state, "reclaim", 3, now, boot, mono, RECLAIM_DELAY, dig, payload)
    return "delay", state


def tick(state, *, now, boot, mono):
    """The record with its pending change's counted time moved on: on the same boot, by the monotonic seconds since the
    last tick; on another boot, or with a monotonic clock that went back, by nothing (the machine was off, or this is
    no clock to count by), and the count starts again from here. The wall clock counts nothing."""
    p = state["pending"]
    if p is None:
        return state
    _boot(boot)
    if type(mono) not in (int, float) or not math.isfinite(mono) or mono < 0:
        raise Refused("mono is the machine's monotonic clock in seconds")
    state = _copy(state)
    p = state["pending"]
    if p["boot"] == boot and mono >= p["mono"]:
        p["elapsed"] = min(p["required"], p["elapsed"] + int(mono - p["mono"]))
        p["mono"] = p["mono"] + int(mono - p["mono"])       # the part of a second carries to the next tick
    else:
        p["boot"], p["mono"] = boot, float(mono)
    p["ticked"] = int(now)
    return state


def due(state):
    """The pending change whose counted time is over, or None."""
    p = state["pending"]
    return p if p is not None and p["elapsed"] >= p["required"] else None


def owner_certs_read(owner_certs):
    """The hub's live owner certificates as {tbsCertificate SHA-256: the hash of the owner key that it is bound to, or
    None}, or None when they were not read. owner_certs may be a function that reads them (called here only), such a
    dict, or any other collection of digests, which binds none of them to a key."""
    if callable(owner_certs):
        owner_certs = owner_certs()
    if owner_certs is None or isinstance(owner_certs, dict):
        return owner_certs
    return dict.fromkeys(owner_certs)


def live_keep(keep, owner_certs, keys=None, signer=None):
    """None when every certificate of keep_tbs is a live owner certificate of the hub's records (owner_certs: their
    tbsCertificate SHA-256, not revoked and not ended, owner_certs_read), else the reason: a recovery keeps a device
    that can still reach the hub, and never only a digest that is unknown or ended (Hugo 7). owner_certs may be a
    function that reads them: it is called only here, so a statement that keeps nothing never reads the hub's records.

    keys (the hashes of the new owner key set): each kept certificate must be bound to one of them (owner_key_sha256
    of cloud_device_certs, B4), so a recovery never keeps only the lost device's certificate, which is bound to the key
    that it removes; a certificate bound to no key (enrolled with no binding, or before the column) is never kept.
    signer (Level 1: the hash of the owner key that signed it): at least one kept certificate must be bound to it."""
    if not keep:
        return "keep_tbs names no owner certificate, so no device would keep access"
    owner_certs = owner_certs_read(owner_certs)
    if owner_certs is None:
        return "the hub's live owner certificates were not read"
    gone = sorted(set(keep) - set(owner_certs))
    if gone:
        return f"keep_tbs names {len(gone)} certificate(s) that are no live owner certificate of this hub"
    if keys is not None:
        loose = [d for d in keep if owner_certs[d] is None or owner_certs[d] not in keys]
        if loose:
            return (f"keep_tbs names {len(loose)} certificate(s) that are bound to no owner key of the new owner key "
                    f"set: an owner device enrolls its certificate with a binding signed by its own key first")
    if signer is not None and not any(owner_certs[d] == signer for d in keep):
        return "keep_tbs names no certificate of the owner device that signed the recovery"
    return None


def owner_cert_binding(text, signature, *, fleet, spki_sha256, owner_keys, now):
    """The hash of the owner key of owner_keys (the central vault's of now) that signed this binding of an owner
    certificate (B4): canonical JSON {v: 1, kind: "cloud-owner-cert", fleet, spki_sha256, at, nonce} of this fleet,
    naming the SubjectPublicKeyInfo SHA-256 of the CSR that it comes with, dated at most BINDING_LIFE before `now` and
    STATEMENT_AHEAD after it, and signed by both checks (vault.owner_signed_by). Refused, or Unchecked when OpenSSL
    could not be asked. A binding names one key of a CSR, so a second use of it binds the same device's key to the
    same owner key again, which gives nothing new."""
    if not isinstance(text, str) or len(text) > 1024:
        raise Refused("an owner certificate's binding is a text of at most 1024 characters")
    said = loads(text, "the binding")
    if not isinstance(said, dict) or set(said) != BINDING_FIELDS or canonical(said) != text:
        raise Refused("the binding is not {v, kind, fleet, spki_sha256, at, nonce} in its canonical form")
    if type(said["v"]) is not int or said["v"] != 1 or said["kind"] != BINDING_KIND or said["fleet"] != fleet or \
            not _int(said["at"]) or not isinstance(said["nonce"], str) or not NONCE.fullmatch(said["nonce"]) or \
            not _hex64(said["spki_sha256"]):
        raise Refused("the binding's version, kind, fleet, time, nonce or key is not one the hub takes")
    if said["spki_sha256"] != spki_sha256:
        raise Refused("the binding names another key than the CSR's")
    if said["at"] < now - BINDING_LIFE or said["at"] > now + STATEMENT_AHEAD:
        raise Refused("the binding is too old, or dated ahead of the hub's clock")
    return _signed(owner_key_set(list(owner_keys)), text, signature)


def still(state, p, owner_keys, beta, owner_certs=None):
    """None when the pending change `p` may still take effect now, else the reason why not: the policy and the beta
    of now for a reclaim, and its owner key that is not enrolled already; for a recovery or a policy change, the owner
    key set that it was asked under, its signer in it, and the recovery key's pin apart from the owner keys; for a
    recovery, keep_tbs live (live_keep)."""
    if p["kind"] == "reclaim":
        try:
            reclaim_decision(state["reclaim_policy"], beta)
        except Refused as e:
            return str(e)
        if key_hash(p["payload"]["owner_key"]) in {key_hash(k) for k in owner_keys}:
            return "the reclaim's owner key is an owner key already, so the reclaim would keep the other old keys"
        return None
    hashes = {key_hash(k) for k in owner_keys}
    if key_set_sha256(owner_keys) != p["payload"]["basis"]:
        return "the owner key set changed since it was asked"
    if p["payload"]["by"] not in hashes:
        return "the owner device that signed it is no longer an owner device"
    pin = state["recovery_sign_p256_pub_sha256"]
    if p["kind"] == "recovery":
        if pin is not None and pin in {key_hash(k) for k in p["payload"]["owner_keys"]}:
            return "its owner key set holds the recovery key"
        return live_keep(p["payload"]["keep_tbs"], owner_certs, keys={key_hash(k) for k in p["payload"]["owner_keys"]},
                         signer=p["payload"]["by"])
    pub = p["payload"]["recovery_sign_p256_pub"]
    if pub is not None and key_hash(pub) in hashes:
        return "its recovery key is an owner key now"
    if p["payload"]["reclaim_policy"] == "immediate" and beta is not True:
        return "reclaim_policy immediate is for hubs of the beta only"
    return None


def complete(state, *, now, owner_keys, beta, owner_certs=None):
    """The record when the change of due() is to be carried out, after the checks of still() of this moment:
    (record, effect), and the caller carries the effect out (cloud_recovery's journal, applying) before it keeps
    the record as done. A change that no longer holds ends as superseded, with an audit entry and effect None."""
    p = due(state)
    if p is None:
        raise Refused("no pending change is due")
    owner_keys = owner_key_set(list(owner_keys))
    state = _copy(state)
    state["pending"] = None
    reason = still(state, p, owner_keys, beta, owner_certs)
    if reason is not None:
        _audit(state, f"{p['kind']}_superseded", now, {"id": p["id"], "digest": p["digest"], "reason": reason})
        return state, None
    effect = _effect(state, p["kind"], p["payload"], basis=key_set_sha256(owner_keys))
    _audit(state, f"{p['kind']}_done", now, {"id": p["id"], "digest": p["digest"]})
    return state, effect


def reclaimed(state, *, now):
    """The record after an immediate reclaim ran: a new owner, so a new epoch, and no recovery key of the owner
    before (N6)."""
    state = _copy(state)
    _new_epoch(state)
    state["dispute"] = None
    state["recovery_sign_p256_pub_sha256"] = None
    state["kept"] = []
    _audit(state, "reclaim_done", now, {"epoch": state["restore_epoch"]})
    return state


def withdrawn(state, *, now, reason):
    """The record after an immediate reclaim of the journal that had not issued its certificate was not run, because
    the checks of this moment refuse it (the hub left the beta): an audit entry, and nothing else changed."""
    state = _copy(state)
    _audit(state, "reclaim_superseded", now, {"reason": reason})
    return state


def abandoned(state, *, now, reason):
    """The record after a recovery of the journal (applying) that can never be carried out any more was ended (Vera
    NEW-3): the owner keys moved since it was decided, a certificate of its keep_tbs is no longer live and bound to a
    key of the new owner key set, a Level 1's signer has none of them, or the journal is of an older hub that does not
    name its signer (by). An audit entry recovery_superseded with the reason; what it revoked already stays revoked,
    as the owner's signed choice."""
    state = _copy(state)
    _audit(state, "recovery_superseded", now, {"reason": reason})
    return state


def _effect(state, kind, payload, basis=None):
    if kind == "policy":
        state["reclaim_policy"] = payload["reclaim_policy"]
        pub = payload["recovery_sign_p256_pub"]
        state["recovery_sign_p256_pub_sha256"] = key_hash(pub) if pub else None
        return {"policy": payload["reclaim_policy"], "recovery_sign_p256_pub": pub}
    _new_epoch(state)
    state["dispute"] = None
    if kind == "recovery":
        return {"owner_keys": payload["owner_keys"], "keep_tbs": payload["keep_tbs"], "basis": basis,
                "by": payload["by"]}        # the Level 1 signer: root checks its certificate again when it runs
    state["recovery_sign_p256_pub_sha256"] = None       # the lost owner's offline key takes the hub back no more
    state["kept"] = []
    return {"reclaim": payload, "immediate": False, "cert": None}


# ---------------------------------------------------------------- signed statements

def _statement(text, state, now):
    """The fields of a statement: canonical JSON of one of FIELDS' kinds, of this fleet, epoch and revision, recent,
    with a nonce, and not taken before."""
    if not isinstance(text, str) or len(text) > 4096:
        raise Refused("a statement is a text of at most 4096 characters")
    said = loads(text, "the statement")
    if not isinstance(said, dict) or said.get("kind") not in FIELDS or set(said) != FIELDS[said["kind"]]:
        raise Refused("the statement is none of " + ", ".join(sorted(FIELDS)) + " with exactly its fields")
    if canonical(said) != text:
        raise Refused("the statement is not in its canonical form")
    if said["v"] != 1 or type(said["v"]) is not int or said["fleet"] != state["fleet"] or not _int(said["at"]) or \
            not isinstance(said["nonce"], str) or not NONCE.fullmatch(said["nonce"]) or \
            type(said["restore_epoch"]) is not int or type(said["revision"]) is not int:
        raise Refused("the statement's version, fleet, time, nonce, epoch or revision is not one the record takes")
    if said["restore_epoch"] != state["restore_epoch"]:
        raise Refused(f"the statement is of restore_epoch {said['restore_epoch']}, and the record is at "
                      f"{state['restore_epoch']}: a statement of another epoch is stale")
    if said["revision"] != state["audit"]["seq"]:
        raise Refused(f"the statement is of revision {said['revision']}, and the record is at "
                      f"{state['audit']['seq']}: a statement of another revision is stale, sign it again")
    if said["at"] < now - STATEMENT_LIFE or said["at"] > now + STATEMENT_AHEAD:
        raise Refused("the statement is too old, or dated ahead of the hub's clock")
    dig = digest(text)
    if dig in state["used"]:
        raise Refused("this statement was taken once already")
    return said, dig


def _signed(keys, text, signature):
    """The hash of the key of `keys` that signed `text`, by both checks (vault.owner_signed_by); Refused when none did,
    Unchecked when OpenSSL could not be asked."""
    if not isinstance(signature, str) or len(signature) > 200:
        raise Refused("a signature is the base64 of a DER ECDSA signature")
    ok, by = vault.owner_signed_by({"owner_keys": list(keys)}, text, signature)
    if ok is None:
        raise Unchecked("OpenSSL could not check the signature this time: nothing changed, send it again")
    if not ok:
        raise Refused("no key that may sign this statement signed it")
    return by


def _signers(keys, text, signatures, most):
    if not isinstance(signatures, (list, tuple)) or not 1 <= len(signatures) <= most:
        raise Refused(f"a statement has 1 to {most} signatures")
    found = [_signed(keys, text, sig) for sig in signatures]
    if len(set(found)) != len(found):
        raise Refused("two signatures of one key count once: a second owner device signs with its own key")
    return found


def _supersede(state, now, why):
    """End the pending change, with an audit entry: a newer change that the record took is in conflict with it."""
    p = state["pending"]
    state["pending"] = None
    _audit(state, f"{p['kind']}_superseded", now, {"id": p["id"], "digest": p["digest"], "reason": why})


def take(state, text, signatures, *, owner_keys, recovery_pub, beta, now, boot, mono, owner_certs=None):
    """Take one signed statement. owner_keys: the central vault's owner keys of now (its configuration);
    recovery_pub: the central vault's copy of the recovery key's public half, or None. Neither ever comes from the
    statement. owner_certs: the hub's live owner certificates (live_keep), which a recovery's keep_tbs must name.
    Returns (outcome, record, effect): effect None, or what the caller carries out before it keeps the record
    ({"owner_keys", "keep_tbs", "basis", "by"}, or {"policy", "recovery_sign_p256_pub"}). Refused when nothing
    changed."""
    owner_keys = owner_key_set(list(owner_keys))
    hashes = {key_hash(k) for k in owner_keys}
    said, dig = _statement(text, state, now)
    state = _copy(state)
    kind = said["kind"]
    pin = state["recovery_sign_p256_pub_sha256"]
    if kind == "cloud-recovery-cancel":
        by = _signers(owner_keys, text, signatures, 1)[0]
        p = state["pending"]
        if p is None or said["pending"] != p["id"]:
            raise Refused("the statement cancels no change that is pending now")
        state["pending"] = None
        state["cancels"] = (state["cancels"] + [{"pending": p["id"], "kind": p["kind"], "by": by,
                                                 "at": int(now)}])[-CANCELS_MOST:]
        outcome, effect = "cancelled", None
        _audit(state, f"{p['kind']}_cancelled", now, {"id": p["id"], "by": by, "digest": dig})
    elif kind == "cloud-recovery":
        level = said["level"]
        new = owner_key_set(said["owner_keys"])
        if type(level) is not int or level not in (1, 2):
            raise Refused("level is 1 (a second owner device signs) or 2 (the offline recovery key signs)")
        keep = tbs_list(said["keep_tbs"], 1)     # Level 2 too: this version provisions no new access (Hugo 7)
        owner_certs = owner_certs_read(owner_certs)         # read once: the bindings are checked once it is signed
        reason = live_keep(keep, owner_certs)
        if reason is not None:
            raise Refused(reason)
        if set(new) == set(owner_keys):
            raise Refused("the statement's owner key set is the one of now")
        if pin is not None and pin in {key_hash(k) for k in new}:
            raise Refused("the new owner key set holds the recovery key, which is an offline key of its own")
        if level == 1:
            by = _signers(owner_keys, text, signatures, 1)[0]
            if by not in {key_hash(k) for k in new}:
                raise Refused("a Level 1 recovery is signed by a second owner device that stays in the owner key set")
            if not hashes - {key_hash(k) for k in new}:
                raise Refused("a Level 1 recovery takes the lost device's key out of the owner key set")
            reason = live_keep(keep, owner_certs, keys={key_hash(k) for k in new}, signer=by)     # B4
            if reason is not None:
                raise Refused(reason)
            _pending(state, "recovery", 1, now, boot, mono, OWNER_CHANGE_DELAY, dig,
                     {"owner_keys": new, "by": by, "keep_tbs": keep, "basis": key_set_sha256(owner_keys)})
            outcome, effect = "pending", None
        else:
            if recovery_pub is None or pin is None:
                raise Refused("this fleet has no recovery key (recovery_sign_p256_pub) set")
            p256_key(recovery_pub, "the central vault's recovery_sign_p256_pub")
            if not hmac.compare_digest(key_hash(recovery_pub), pin):
                raise Refused("the central vault's copy of recovery_sign_p256_pub is not the key that the record pins")
            _signers([recovery_pub], text, signatures, 1)
            reason = live_keep(keep, owner_certs, keys={key_hash(k) for k in new})        # B4
            if reason is not None:
                raise Refused(reason)
            superseded = state["pending"]
            if state["cancels"] or superseded is not None:
                state["dispute"] = {"opened": int(now), "digest": dig,
                                    "cancelled_by": sorted({c["by"] for c in state["cancels"]}),
                                    "cancelled": [c["pending"] for c in state["cancels"]],
                                    "superseded": superseded["id"] if superseded else None}
            else:
                state["dispute"] = None         # N5: the owner's next change of the key set ends the dispute
            state["pending"] = None
            _new_epoch(state)
            outcome, effect = "recovered", {"owner_keys": new, "keep_tbs": keep, "basis": key_set_sha256(owner_keys),
                                            "by": None}
            _audit(state, "recovery_level2", now, {"digest": dig, "keys": key_set_sha256(new),
                                                   "dispute": state["dispute"] is not None})
    else:
        policy, pub = said["reclaim_policy"], said["recovery_sign_p256_pub"]
        if policy not in POLICIES:
            raise Refused(f"reclaim_policy is one of {', '.join(POLICIES)}")
        if policy == "immediate" and beta is not True:
            raise Refused("reclaim_policy immediate is for hubs of the beta only, and this hub is not one")
        if pub is not None:
            p256_key(pub, "recovery_sign_p256_pub")
            if key_hash(pub) in hashes:
                raise Refused("the recovery key is an offline key of its own, never an owner device's key")
        signers = _signers(owner_keys, text, signatures, 2)
        payload = {"reclaim_policy": policy, "recovery_sign_p256_pub": pub}
        if len(signers) == 2:
            p = state["pending"]
            if p is not None and p["kind"] == "policy":
                _supersede(state, now, "a co-signed policy change took effect after it")
            elif p is not None and p["kind"] == "reclaim" and policy == "disabled":
                _supersede(state, now, "the owner turned the operator's reclaim off")
            effect = _effect(state, "policy", payload)
            outcome = "changed"
            _audit(state, "policy_changed", now, {"digest": dig, "policy": policy,
                                                  "recovery": state["recovery_sign_p256_pub_sha256"]})
        else:
            _pending(state, "policy", 0, now, boot, mono, OWNER_CHANGE_DELAY, dig,
                     dict(payload, by=signers[0], basis=key_set_sha256(owner_keys)))
            outcome, effect = "pending", None
    state["used"] = (state["used"] + [dig])[-USED_MOST:]
    return outcome, state, effect


# ---------------------------------------------------------------- what the owner's devices read and pin

def spki_sha256(public_b64):
    """The SHA-256 of the SubjectPublicKeyInfo (DER) of a P-256 point given as the base64 of its 65 bytes."""
    return hashlib.sha256(P256_SPKI_HEAD + base64.b64decode(public_b64)).hexdigest()


def _bound(state):
    """What of the view the checkpoint signs beside the pins: the pending change's fixed fields, the dispute and the
    recovery key's pin."""
    p = state["pending"]
    return {"pending": None if p is None else {k: p[k] for k in ("id", "kind", "level", "requested", "required")},
            "dispute_sha256": None if state["dispute"] is None else digest(canonical(state["dispute"])),
            "recovery_sign_p256_pub_sha256": state["recovery_sign_p256_pub_sha256"]}


def checkpoint(state, *, owner_keys, ca_spki_sha256, issued):
    """The checkpoint that the hub signs with its Hub-Owner-CA key (checkpoint_sig) and a client pins: canonical JSON.
    issued: the hour of the signing, in Unix seconds (CHECKPOINT_EVERY)."""
    return canonical({"v": 1, "fleet": state["fleet"], "hub_owner_ca_spki_sha256": ca_spki_sha256,
                      "owner_key_set_sha256": key_set_sha256(owner_keys), "reclaim_policy": state["reclaim_policy"],
                      "restore_epoch": state["restore_epoch"], "last_seq": state["audit"]["seq"],
                      "last_hash": state["audit"]["hash"], "issued": int(issued), **_bound(state)})


def view(state, *, owner_keys, ca_spki_sha256, now, checkpoint_text=None, checkpoint_sig=None):
    """The `cloud_reclaim` field of GET /ui/state and /ui/stream (api/changes/cloud_mtls.md): the policy, the pending
    change with its countdown, the dispute, the pins and the audit's checkpoint. Public values only: no statement, no
    CSR, no key but hashes."""
    p = state["pending"]
    pending = None if p is None else {
        "id": p["id"], "kind": p["kind"], "level": p["level"], "requested": p["requested"],
        "required_seconds": p["required"], "elapsed_seconds": p["elapsed"],
        "remaining_seconds": max(0, p["required"] - p["elapsed"]), "counted_at": p["ticked"]}
    return {"reclaim_policy": state["reclaim_policy"], "pending": pending, "dispute": state["dispute"],
            "pins": {"hub_owner_ca_spki_sha256": ca_spki_sha256,
                     "owner_key_set": sorted(key_hash(k) for k in owner_keys),
                     "owner_key_set_sha256": key_set_sha256(owner_keys),
                     "reclaim_policy": state["reclaim_policy"], "restore_epoch": state["restore_epoch"],
                     "revision": state["audit"]["seq"],
                     "recovery_sign_p256_pub_sha256": state["recovery_sign_p256_pub_sha256"]},
            "audit": {"last_seq": state["audit"]["seq"], "last_hash": state["audit"]["hash"],
                      "log": state["audit"]["log"], "checkpoint": checkpoint_text, "checkpoint_sig": checkpoint_sig},
            "time": int(now)}


PIN_KEYS = ("v", "fleet", "hub_owner_ca_spki_sha256", "owner_key_set_sha256", "reclaim_policy", "restore_epoch",
            "last_seq", "last_hash")


def view_bound(shown, c):
    """True when the view `shown` (cloud_reclaim) holds what the signed checkpoint `c` binds: its pending change's
    fixed fields, its dispute, its pins and its audit's last entry: both copies of the policy, the revision as the
    audit's last_seq, and the listed owner key set by its own SHA-256 (Hugo 9). The countdown's moving values
    (elapsed_seconds, remaining_seconds, counted_at) are advisory: no checkpoint signs them."""
    try:
        p = shown["pending"]
        pending = None if p is None else {"id": p["id"], "kind": p["kind"], "level": p["level"],
                                          "requested": p["requested"], "required": p["required_seconds"]}
        dispute = None if shown["dispute"] is None else digest(canonical(shown["dispute"]))
        pins = shown["pins"]
        listed = pins["owner_key_set"]
        if not isinstance(listed, list) or not all(map(_hex64, listed)) or listed != sorted(set(listed)):
            return False
        named = hashlib.sha256(",".join(listed).encode()).hexdigest()
        return pending == c["pending"] and dispute == c["dispute_sha256"] and \
            pins["recovery_sign_p256_pub_sha256"] == c["recovery_sign_p256_pub_sha256"] and \
            pins["reclaim_policy"] == c["reclaim_policy"] and shown["reclaim_policy"] == c["reclaim_policy"] and \
            type(pins["revision"]) is int and pins["revision"] == c["last_seq"] and named == c["owner_key_set_sha256"] \
            and pins["restore_epoch"] == c["restore_epoch"] and \
            pins["owner_key_set_sha256"] == c["owner_key_set_sha256"] and \
            pins["hub_owner_ca_spki_sha256"] == c["hub_owner_ca_spki_sha256"] and \
            shown["audit"]["last_seq"] == c["last_seq"] and shown["audit"]["last_hash"] == c["last_hash"]
    except (KeyError, TypeError):
        return False


def client_check(pinned, checkpoint_text, checkpoint_sig, *, ca_public_key, fleet, now, log=(), shown=None):
    """The client's check of a checkpoint, the reference for the apps: (verdict, new pin). pinned: the client's last
    pin (PIN_KEYS), or None for a first read or an explicit resync (trust on first use, after the pairing's own CA
    check). ca_public_key: the base64 of the pinned Hub-Owner-CA's 65-byte public point; fleet: the fleet that the
    client paired with. Verdicts: "ok"; "bad_signature" (also a checkpoint whose SPKI is not the key that signed it);
    "foreign" (another version or fleet); "ca_changed"; "stale" (issued longer than CHECKPOINT_STALE ago, or ahead of
    the client's clock); "rollback" (an older epoch or audit sequence than the pin); "fork" (the pin's sequence with
    another hash, a changed pin with no new audit entry, a log that does not chain from the pin, or a view `shown`
    that is not the one the checkpoint signs); "resync" (a newer sequence with no log back to the pin: the client
    reads again, or the owner chooses a resync, pinned=None). Only "ok" moves the pin. log: the audit entries of the
    same read (view's audit.log)."""
    if not isinstance(checkpoint_text, str) or not isinstance(checkpoint_sig, str) or \
            vault.owner_signed({"owner_keys": [ca_public_key]}, checkpoint_text, checkpoint_sig) is not True:
        return "bad_signature", pinned
    try:
        c = loads(checkpoint_text, "the checkpoint")
        if not isinstance(c, dict) or c.get("v") != 1 or c.get("fleet") != fleet or not FLEET.fullmatch(fleet):
            return "foreign", pinned
        if c["hub_owner_ca_spki_sha256"] != spki_sha256(ca_public_key):
            return "bad_signature", pinned
        if pinned is not None and c["hub_owner_ca_spki_sha256"] != pinned["hub_owner_ca_spki_sha256"]:
            return "ca_changed", pinned
        if c["issued"] < now - CHECKPOINT_STALE or c["issued"] > now + STATEMENT_AHEAD:
            return "stale", pinned
        if shown is not None and not view_bound(shown, c):
            return "fork", pinned
        pin = {k: c[k] for k in PIN_KEYS}
    except (Refused, KeyError, TypeError, ValueError):
        return "foreign", pinned
    if pinned is None:
        return "ok", pin
    if pinned.get("v") != 1 or pinned.get("fleet") != fleet:
        return "foreign", pinned
    if c["restore_epoch"] < pinned["restore_epoch"] or c["last_seq"] < pinned["last_seq"]:
        return "rollback", pinned
    if c["last_seq"] == pinned["last_seq"]:
        return ("ok", pin) if pin == pinned else ("fork", pinned)
    if not any(isinstance(i, dict) and i.get("seq") == pinned["last_seq"] + 1 for i in log or ()):
        return "resync", pinned
    if not chain_holds(log, pinned, c):
        return "fork", pinned
    return "ok", pin


def chain_holds(log, pinned, c):
    """False when the entries of `log` do not chain (each hash is SHA-256 of its prev and its entry, each prev the hash
    before it), when the last of them is not the checkpoint's last_hash, or when the entry after the pin's sequence
    does not follow the pin's hash: a newer checkpoint is proven from the pin, entry by entry."""
    if not log:
        return False
    prev = None
    try:
        for item in log:
            entry = {k: item[k] for k in ("seq", "kind", "at", "detail", "prev")}
            if prev is not None and (item["prev"] != prev["hash"] or item["seq"] != prev["seq"] + 1):
                return False
            if hashlib.sha256((item["prev"] + ":" + canonical(entry)).encode("utf-8")).hexdigest() != item["hash"]:
                return False
            if pinned is not None and item["seq"] == pinned["last_seq"] and item["hash"] != pinned["last_hash"]:
                return False
            if pinned is not None and item["seq"] == pinned["last_seq"] + 1 and item["prev"] != pinned["last_hash"]:
                return False
            prev = item
    except (KeyError, TypeError):
        return False
    return prev["seq"] == c["last_seq"] and prev["hash"] == c["last_hash"]


def signature_b64(der):
    return base64.b64encode(der).decode("ascii")
