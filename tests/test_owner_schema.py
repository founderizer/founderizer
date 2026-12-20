"""The released tool catalog and the generated clients use the same owner API contract."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import owner_mcp
from leftovers import ROOT as KIT


ROOT = Path(KIT)
SWIFT = "app/Sources/FleetCore/Generated/HubWireModels.generated.swift"
CS = "app/windows/Founderizer.Core/Generated/HubWireModels.g.cs"
OUTPUTS = (SWIFT, CS, "owner-tools.json", "api/REFERENCE.md")
LOCK = "api/write-contracts.lock.json"          # the write-contract lock (SPEC-V34 3.A6, DECISIONS.md 2.1.6)
LOCK_FIXTURE = "app/Tests/FleetOwnerAPITests/Fixtures/write-contracts.lock.json"


def check(root):
    return subprocess.run([sys.executable, "-B", "api/generate.py", "--check"], cwd=root,
                          capture_output=True, text=True, timeout=5)


class OwnerCatalog(unittest.TestCase):
    @unittest.skipUnless((ROOT / "api/owner_schema.py").is_file(), "schema belongs to the source checkout")
    def test_runtime_constants_match_the_source_schema(self):
        from api import owner_schema

        for name in sorted(vars(owner_schema).keys() & vars(owner_mcp).keys()):
            if not name.isupper():
                continue
            schema, runtime = getattr(owner_schema, name), getattr(owner_mcp, name)
            if name in {"ABSENT", "SWIFT_WRITES", "SWIFT_READS", "READ_ONLY"}:
                schema, runtime = sorted(schema), sorted(runtime)
            if name == "FROM_THE_HUB":
                # The SSH install command lives in the runtime. Only the enums come from the schema.
                runtime = {k: v for k, v in runtime.items() if k != "hub.TAILSCALE_INSTALL"}
            with self.subTest(name=name):
                self.assertEqual(json.dumps(schema, sort_keys=True), json.dumps(runtime, sort_keys=True))

    @unittest.skipUnless((ROOT / "api/owner_schema.py").is_file(), "schema belongs to the source checkout")
    def test_unknown_category_cannot_enter_the_tool_map(self):
        from api import owner_schema

        with self.assertRaisesRegex(ValueError, "stray: unknown category Other"):
            owner_schema.tool("Other", "stray", "A tool without a category.", {}, (), "adapter")

    def test_clients_use_the_same_catalog_with_their_own_tools_enabled(self):
        table = json.loads((ROOT / "owner-tools.json").read_bytes())
        python = {t["name"] for t in owner_mcp.tools()}
        apps = {name for _, name in owner_mcp.PROGRAM_TOOLS}
        tools = {t["name"]: t for t in table["tools"] + table["program_tools"]}
        self.assertEqual(python, {name for name, tool in tools.items() if "python" in tool["clients"]})
        self.assertEqual(python | apps, set(tools))
        for tool in tools.values():
            for key in tool["operations"] + tool.get("swift_operations", []) + tool.get("after_write", []):
                op = table["operations"][key]
                self.assertIn(op["method"], ("GET", "POST"))
                self.assertTrue(op["path"].startswith("/ui/"))
                self.assertEqual(op["path_fields"], re.findall(r"{(\w+)}", op["path"]))
                self.assertTrue(op["request"] and op["response"] and op["auth"])
        if (ROOT / SWIFT).is_file():
            for language in (SWIFT, CS):
                source = (ROOT / language).read_text()
                names = re.search(r'// Owner tool names\n(.*?)// End owner tool names', source, re.S)
                self.assertEqual(set(re.findall(r'"(\w+)"', names[1])), set(tools))

    def test_tool_words_name_founderizer_business_and_never_for_teams(self):
        # The paid edition is Founderizer Business (G-15): no tool's description, field description or "what" says
        # the old name. Ids stay: claim_teams, /ui/teams/claim and the field teams are contract, not words.
        table = json.loads((ROOT / "owner-tools.json").read_bytes())
        old = {t["name"]: re.findall(r".{0,40}for\s+Teams.{0,20}", json.dumps(t, ensure_ascii=False))
               for t in table["tools"] + table["program_tools"]}
        self.assertEqual({name: hits for name, hits in old.items() if hits}, {})
        for name in ("claim_teams", "save_company"):
            with self.subTest(name=name):
                self.assertIn("Founderizer Business", json.dumps(
                    next(t for t in table["tools"] + table["program_tools"] if t["name"] == name)))

    @unittest.skipUnless((ROOT / "app").is_dir(), "the native parity vectors belong to the source checkout")
    def test_shared_requests_follow_the_declared_method_path_and_fields(self):
        # The Python fixture producer and the Swift parity suite execute these same calls.
        fixture = json.loads((ROOT / "app/Tests/FleetOwnerAPITests/Fixtures/owner-parity.json").read_bytes())
        cases = fixture["cases"]
        observed = fixture["catalog_execution"]  # IDs recovered at transport after changing the descriptor paths
        self.assertGreaterEqual(100 * len(observed), 85 * len(owner_mcp.tools()))
        for name, keys in observed.items():
            declared = set(owner_mcp.TOOL_ENTRIES[name]["operations"])
            self.assertTrue(declared.intersection(keys), name)
            self.assertFalse(set(keys) - declared - {"head"}, name)
        table = owner_mcp.OWNER_TABLE
        tools = {t["name"]: t for t in table["tools"] if "swift" in t["clients"] and t["operations"]}
        covered = set()
        for case in cases:
            tool = tools.get(case["tool"])
            if tool is None:
                continue
            for request in case["requests"]:
                matches = set()
                for key in set(tool["operations"]) | {"head", "overview"}:
                    op = table["operations"][key]
                    path = re.sub(r"{\w+}", "[^/]+", op["path"])
                    if (op["method"] == request["method"] and re.fullmatch(path, request["path"])
                            and request["query"].keys() <= op["query"].keys()
                            and (op["binary"] or set(request["body"] or {}) <= op["body"].keys())):
                        matches.add(key)
                self.assertTrue(matches, (case["name"], request["method"], request["path"]))
                if matches.intersection(tool["operations"]):
                    covered.add(tool["name"])
        self.assertEqual(covered, set(tools))

    def test_each_page_and_automatic_team_base_reaches_the_transport(self):
        from test_owner_mcp import parity_sample, trace_catalog_requests

        def respond(method, path, *args, **kwargs):
            return owner_mcp.Answer(200, {"db": "g", "sha256": "team-base"}, b"", {})

        with tempfile.TemporaryDirectory() as folder, patch.object(owner_mcp, "HOME", Path(folder)), \
                patch.object(owner_mcp, "CLIENT_FILE", Path(folder) / "client"), \
                patch.dict(owner_mcp.GENERATION, db="g"), patch.object(owner_mcp, "call", respond), \
                trace_catalog_requests() as seen:
            owner_mcp.TOOLS.update({t["name"]: t for t in owner_mcp.tools()})
            for page in owner_mcp.PAGES:
                key = "page_" + page
                # request_id and stop_uid are UUIDs, which the adapter checks before any request
                args = {part: 1 if part == "id" else "00000000-0000-4000-8000-000000000001"
                        if part in ("request_id", "stop_uid") else "example"
                        for part in owner_mcp.OPERATIONS[key]["path_fields"]}
                if set(args) & set(owner_mcp.PAGE_PINNED.get(page, ())):
                    args["db"] = "g"            # a stop_uid is bound to one generation: it goes only with db
                with self.subTest(page=page):
                    result, failed = owner_mcp.call_tool("fleet_read", dict(args, page=page))
                    self.assertFalse(failed, result)
                    self.assertIn(key, seen["fleet_read"])
            for entry in owner_mcp.OWNER_TABLE["tools"]:
                if entry["kind"] != "with_base" or "base_sha256" in entry["inputSchema"]["required"]:
                    continue
                schema = entry["inputSchema"]
                args = {field: parity_sample(field, schema["properties"][field]) for field in schema["required"]}
                with self.subTest(tool=entry["name"]):
                    result, failed = owner_mcp.call_tool(entry["name"], args)
                    self.assertFalse(failed, result)
                    self.assertTrue({"page_team", entry["name"]} <= seen[entry["name"]])

    def test_generated_path_segments_match_the_python_transport(self):
        for raw, escaped in [("/", "%2F"), ("?", "%3F"), ("#", "%23"), (" ", "%20"), ("%", "%25"),
                             ("\0", "%00"), ("é", "%C3%A9")]:
            self.assertEqual(owner_mcp.operation("profile", agent=raw)[1], "/ui/profiles/" + escaped)
        for raw in ("", ".", ".."):
            with self.assertRaises(owner_mcp.Refused):
                owner_mcp.operation("profile", agent=raw)

    def test_declarative_command_and_native_adapter_send_the_schema_route(self):
        declared = next(t for t in owner_mcp.OWNER_TABLE["tools"] if t["name"] == "check_machine")
        with patch.dict(declared, fields=["note"]), patch.dict(owner_mcp.OPERATIONS["check_machine"],
                path="/ui/test/{agent}", body={"note": {}}), patch.object(owner_mcp, "command") as send:
            run = next(t["run"] for t in owner_mcp.tools() if t["name"] == "check_machine")
            run({"agent": "a/b", "note": "from schema", "ignored": True})
            self.assertEqual(send.call_args.args[:2], ("/ui/test/a%2Fb", {"note": "from schema"}))
        with patch.dict(owner_mcp.OPERATIONS["decline"], path="/ui/test/{need}"), patch.object(owner_mcp, "command") as send:
            run = next(t["run"] for t in owner_mcp.tools() if t["name"] == "decline_secret_request")
            run({"need": " 3", "reason": "later"})
            self.assertEqual(send.call_args.args[:2], ("/ui/test/3", {"decline": "later"}))

    @unittest.skipUnless((ROOT / "api").is_dir(), "generator belongs to the source checkout")
    def test_checked_in_artifacts_are_current(self):
        result = check(ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless((ROOT / "api").is_dir(), "generator belongs to the source checkout")
    def test_check_detects_one_byte_of_drift_without_repair(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in (*OUTPUTS, "api/generate.py", "api/owner_schema.py", LOCK):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            self.assertEqual(check(root).returncode, 0)
            damaged = root / SWIFT
            old = damaged.read_bytes().replace(b"\n", b"\r\n", 1)
            damaged.write_bytes(old)
            result = check(root)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stderr, f"{SWIFT} differs from the schema. Run python3 api/generate.py.\n")
            self.assertEqual(old, damaged.read_bytes())

    @unittest.skipUnless((ROOT / LOCK).is_file(), "the write-contract lock belongs to the source checkout")
    def test_the_lock_holds_each_write_tools_contract_and_a_change_without_its_reason_fails_the_check(self):
        """SPEC-V34 3.A6 and DECISIONS.md 2.1.6: the lock holds the contract digest of each of the 80 write tools of
        this server and 80 Swift write tools. Swift checks its two program-specific descriptions at runtime.
        The two clients share the other catalog contracts. The Swift tests' copy is the same bytes. A write tool whose words change, a write
        tool that is not in the lock and an entry of no write tool each fail --check, which repairs nothing. Bugs: a
        write tool's schema changes under a running session of an older catalog, which then sends a command that the
        hub reads another way; a new write tool goes out with no reason."""
        from api import owner_schema

        lock = json.loads((ROOT / LOCK).read_bytes())
        self.assertEqual(lock["version"], 1)
        catalog = owner_schema.catalog()
        swift = {tool["name"]: owner_schema.write_contract(tool)
                 for tool in catalog["tools"] + catalog["program_tools"]
                 if tool["kind"] != "absent" and not tool["annotations"]["readOnlyHint"]}
        self.assertEqual(len(swift), 80)
        self.assertEqual(set(lock["swift"]), set(swift))
        for name, digest in swift.items():
            entry = lock["swift"][name]
            self.assertTrue(entry["reason"].strip(), name)
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$", name)
            if name in ("answer_needs_you", "cloud_step"):
                self.assertNotEqual(entry["sha256"], digest, name)
            else:
                self.assertEqual(entry["sha256"], digest, name)
        self.assertEqual(lock["python"], owner_schema.write_lock())
        writes = [t for t in owner_mcp.tools() if not t["annotations"]["readOnlyHint"]]
        self.assertEqual(len(writes), 80)
        self.assertEqual({t["name"]: owner_schema.write_contract(t) for t in writes},
                         {name: entry["sha256"] for name, entry in lock["python"].items()})
        self.assertEqual({lock["python"][name]["reason"] for name in ("goal_state", "stop_chat")},
                         {owner_schema.WRITE_LOCK_REASONS["goal_state"], owner_schema.WRITE_LOCK_REASONS["stop_chat"]})
        if (ROOT / LOCK_FIXTURE).is_file():
            self.assertEqual((ROOT / LOCK_FIXTURE).read_bytes(), (ROOT / LOCK).read_bytes())
        changed = ("\n_tools = tools\n\n\ndef tools():\n    found = _tools()\n    for one in found:\n"
                   "        if one[\"name\"] == \"goal_state\":\n            one[\"description\"] += \" One more word.\"\n"
                   "    return found\n")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in (*OUTPUTS, "api/generate.py", "api/owner_schema.py", LOCK):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            schema = root / "api/owner_schema.py"
            schema.write_text(schema.read_text() + changed)
            result = check(root)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(f"{LOCK}: the contract of the write tool goal_state changed", result.stderr)
            self.assertEqual((root / LOCK).read_bytes(), (ROOT / LOCK).read_bytes())
            shutil.copyfile(ROOT / "api/owner_schema.py", schema)
            held = json.loads((root / LOCK).read_bytes())
            held["python"]["no_such_write"] = held["python"].pop("stop_chat")
            (root / LOCK).write_text(json.dumps(held))
            result = check(root)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(f"{LOCK}: the write tool stop_chat is not in the lock.", result.stderr)
            self.assertIn(f"{LOCK}: no_such_write is no write tool of the catalog now.", result.stderr)
