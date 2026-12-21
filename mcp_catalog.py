"""The curated catalog of connected tools: what fleet-mcp-proxy may call, for whom, and with what (slate item T-M1,
brief 1.2 and 1.3). The catalog is a signed policy (signed_policy.py) of kind KIND:

    {"kind": "mcp-catalog", "counter": 7, "issued": <s>, "expires": <s>,
     "providers": [{"id": "acme", "url": "https://mcp.acme.example/mcp", "limits": {},     # limits: optional
                    "tools": [{"name": "list_invoices", "schema_sha256": <64 hex>, "description": <catalog words>,
                               "access": "read" | "use",
                               "args": {"properties": {<name>: <rule>}, "required": [<name>]}}]}]}

- The catalog is the allow-list: a tool that it does not name is never shown and never called, whatever the server
  says. A server's readOnlyHint only narrows: false refuses a catalog read tool to a read grant, and true never makes a
  use tool readable.
- The proxy reaches only a provider's `url`, which must be a public HTTPS address (remote_mcp.mcp_remote).
- An agent sees only the catalog's own `description`, never the server's.
- `schema_sha256` pins the tool's inputSchema as the server sends it (schema_sha256()). A tool that the server drops,
  renames or sends with another inputSchema is disabled (DriftGuard) and stays disabled, across restarts, until a
  catalog with a higher counter comes; each disable gives one health notice.
- `args` is a restricted schema that each call's arguments must meet (check_args): only the named properties, each a
  string (with `max_length`, at most MAX_TEXT, and an optional `enum`), an integer (optional `minimum`, `maximum`) or a
  boolean, the `required` ones present, and no text that holds "://" (no arbitrary address goes to a vendor).
- A tool's grant is keyed by (agent, connection, provider account, tool name): the hub holds the first three and
  answers the proxy for the one tool (fleet_mcp_proxy.checked_identity); the catalog holds the tool's pins.
- `limits` is the reserved place of a provider's per-connection caps (a monthly call cap, for a vendor that bills an
  overage). Until the proxy enforces one, only an empty object is taken: a cap that nothing keeps is refused."""
import hashlib
import json
import os
import re
import tempfile
import time

import remote_mcp
import signed_policy
from signed_policy import PolicyRefused

KIND = "mcp-catalog"
ACCESS = ("read", "use")
GRANTS = ("read", "use")
TOOL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")
PROVIDER_ID = re.compile(r"[a-z][a-z0-9-]{0,31}")
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_TEXT = 4096
MAX_DESCRIPTION = 2000
MAX_NOTICES = 100
# The refusals of a decision, as the proxy gives them to the hub
REFUSALS = ("catalog_expired", "catalog_invalid", "schema_drift", "not_in_allowlist", "args_refused")


class Refused(Exception):
    def __init__(self, code, detail=""):
        assert code in REFUSALS, code
        super().__init__("%s: %s" % (code, detail) if detail else code)
        self.code, self.detail = code, detail


def schema_bytes(schema):
    """The exact bytes that schema_sha256 hashes: the inputSchema as JSON with keys sorted by code point, no space,
    UTF-8 with non-ASCII characters as they are, a float as Python writes it (its shortest round-trip form), and no NaN
    or Infinity. The catalog's author runs this same function on the schema that the server sent."""
    return json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def schema_sha256(schema):
    return hashlib.sha256(schema_bytes(schema)).hexdigest()


def _whole(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _rule_ok(rule):
    if not isinstance(rule, dict) or rule.get("type") not in ("string", "integer", "boolean"):
        return False
    kind = rule["type"]
    if kind == "string":
        if set(rule) - {"type", "max_length", "enum"} or not _whole(rule.get("max_length")) \
                or not 1 <= rule["max_length"] <= MAX_TEXT:
            return False
        enum = rule.get("enum")
        return enum is None or (isinstance(enum, list) and enum and all(isinstance(e, str) for e in enum))
    if kind == "integer":
        return not set(rule) - {"type", "minimum", "maximum"} and all(
            _whole(rule[k]) for k in ("minimum", "maximum") if k in rule)
    return set(rule) == {"type"}


def _tool_ok(tool):
    if not isinstance(tool, dict) or set(tool) != {"name", "schema_sha256", "description", "access", "args"}:
        return False
    args = tool["args"]
    return (isinstance(tool["name"], str) and TOOL_NAME.fullmatch(tool["name"])
            and isinstance(tool["schema_sha256"], str) and SHA256.fullmatch(tool["schema_sha256"])
            and isinstance(tool["description"], str) and 0 < len(tool["description"]) <= MAX_DESCRIPTION
            and tool["access"] in ACCESS
            and isinstance(args, dict) and set(args) <= {"properties", "required"}
            and isinstance(args.get("properties", {}), dict)
            and all(isinstance(k, str) and _rule_ok(v) for k, v in args.get("properties", {}).items())
            and isinstance(args.get("required", []), list)
            and all(r in args.get("properties", {}) for r in args.get("required", [])))


class Catalog:
    """A verified catalog. from_envelope() is the only way in: signature, kind, counter and expiry by signed_policy,
    then the shape of each provider and tool."""

    def __init__(self, payload):
        self.payload = payload
        self.counter, self.expires = payload["counter"], payload["expires"]
        providers = payload.get("providers")
        if not isinstance(providers, list):
            raise PolicyRefused("invalid", "providers")
        self.providers = {}
        for provider in providers:
            if not isinstance(provider, dict) or set(provider) - {"limits"} != {"id", "url", "tools"} \
                    or provider.get("limits", {}) != {} \
                    or not isinstance(provider["id"], str) or not PROVIDER_ID.fullmatch(provider["id"]) \
                    or provider["id"] in self.providers or not remote_mcp.mcp_remote({"url": provider["url"]}) \
                    or not isinstance(provider["tools"], list) or not all(_tool_ok(t) for t in provider["tools"]):
                raise PolicyRefused("invalid", "provider %r" % (provider.get("id") if isinstance(provider, dict)
                                                                else None,))
            tools = {t["name"]: t for t in provider["tools"]}
            if len(tools) != len(provider["tools"]):
                raise PolicyRefused("invalid", "a tool twice in %s" % provider["id"])
            self.providers[provider["id"]] = {"url": provider["url"], "tools": tools}

    @classmethod
    def from_envelope(cls, envelope, *, keys, store, now=time.time):
        # The shape is checked inside verify, before the counter moves (a signed catalog of a bad shape locks out none)
        return signed_policy.verify(envelope, keys=keys, kind=KIND, store=store, now=now, check=cls)

    def tool(self, provider, name):
        entry = self.providers.get(provider)
        return entry["tools"].get(name) if entry else None


class DriftGuard:
    """The tools that drift disabled under one catalog counter, kept in a JSON file of the proxy's own user, and the
    health notices that their disables gave. A higher counter clears both; nothing else enables a tool again."""

    def __init__(self, path, notify=None):
        self.path, self.notify = path, notify or (lambda notice: None)
        self.state = self._read()

    def _read(self):
        try:
            with open(self.path, "rb") as handle:
                data = handle.read(1024 * 1024)
        except FileNotFoundError:
            return {"counter": 0, "disabled": {}, "notices": []}
        except OSError as error:
            raise PolicyRefused("state_damaged", type(error).__name__) from None
        try:
            state = json.loads(data.decode("utf-8"))
            if not isinstance(state, dict) or set(state) != {"counter", "disabled", "notices"} \
                    or not _whole(state["counter"]) or not isinstance(state["disabled"], dict) \
                    or not isinstance(state["notices"], list) \
                    or not all(isinstance(k, str) and isinstance(v, str) for k, v in state["disabled"].items()):
                raise ValueError("shape")
        except (ValueError, UnicodeError):
            raise PolicyRefused("state_damaged", "drift record") from None
        return state

    def _write(self):
        folder = os.path.dirname(os.path.abspath(self.path))
        handle, temporary = tempfile.mkstemp(prefix=".drift-", dir=folder)
        try:
            with os.fdopen(handle, "wb") as out:
                out.write(json.dumps(self.state, sort_keys=True).encode("utf-8"))
                out.flush()
                os.fsync(out.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise

    def adopt(self, catalog):
        """Called with each verified catalog. A higher counter enables every tool again (a new signed pin)."""
        if catalog.counter > self.state["counter"]:
            self.state = {"counter": catalog.counter, "disabled": {}, "notices": []}
            self._write()

    def disabled(self, provider, name):
        return self.state["disabled"].get("%s/%s" % (provider, name))

    def observe(self, catalog, provider, live, now=time.time):
        """Compare the server's tool list (`live`: {name: {"schema_sha256", ...}}) with the catalog's pins. Each catalog
        tool that is missing or whose schema changed is disabled: written before the notice goes and before any call
        can use it. Returns the new notices. A tool that the catalog does not name is passed over."""
        entry = catalog.providers.get(provider)
        new = []
        for name, pinned in (entry["tools"].items() if entry else ()):
            key = "%s/%s" % (provider, name)
            if key in self.state["disabled"]:
                continue
            seen = live.get(name)
            reason = "missing" if seen is None else (
                "schema_drift" if seen.get("schema_sha256") != pinned["schema_sha256"] else None)
            if reason:
                self.state["disabled"][key] = reason
                new.append({"kind": "mcp_tool_disabled", "provider": provider, "tool": name, "reason": reason,
                            "catalog": catalog.counter, "at": int(now())})
        if new:
            self.state["notices"] = (self.state["notices"] + new)[-MAX_NOTICES:]
            self._write()
            for notice in new:
                self.notify(notice)
        return new


def decide(catalog, guard, provider, name, grant, live, now=time.time):
    """The catalog's entry of a tool that this grant may call now, or Refused. `live` is the server's tool list of this
    same session, after guard.observe(): a call never goes without a fresh drift check."""
    if catalog is None:
        raise Refused("catalog_invalid")
    if not signed_policy.still_valid(catalog.payload, now):
        raise Refused("catalog_expired")
    tool = catalog.tool(provider, name)
    if tool is None or grant not in GRANTS:
        raise Refused("not_in_allowlist")
    if guard.disabled(provider, name) or name not in live \
            or live[name].get("schema_sha256") != tool["schema_sha256"]:
        raise Refused("schema_drift")
    if grant == "read" and (tool["access"] != "read" or live[name].get("read_only_hint") is False):
        raise Refused("not_in_allowlist")
    return tool


def check_args(tool, args):
    """None when `args` meets the tool's restricted schema, else Refused args_refused."""
    rules = tool["args"].get("properties", {})
    if not isinstance(args, dict) or set(args) - set(rules) or any(r not in args for r in tool["args"].get(
            "required", [])):
        raise Refused("args_refused", "names")
    for key, value in args.items():
        rule = rules[key]
        if rule["type"] == "string":
            if not isinstance(value, str) or len(value) > rule["max_length"] or "://" in value \
                    or ("enum" in rule and value not in rule["enum"]):
                raise Refused("args_refused", key)
        elif rule["type"] == "integer":
            if not _whole(value) or value < rule.get("minimum", value) or value > rule.get("maximum", value):
                raise Refused("args_refused", key)
        elif not isinstance(value, bool):
            raise Refused("args_refused", key)
