"""Agent artifacts stage 1, piece 1 step C (app routes, twin wait, DEVICE_PAGE, owner_mcp boundary, message links):
- Dormancy & keyless hub: 409 refusal on keyless hub and while pages_open() is False, 'pages' absent from
  ui_features() while closed and present only while open.
- /ui/pages/ routes: list (all / ?agent=), metadata + lists schema + file manifest + inline CSP script_hashes,
  file download with exact H12 sandbox headers (application/octet-stream, attachment, CSP: sandbox, nosniff,
  no-store, X-Fleet-SHA256) and refusal of paths not in page_files.
- Row reads and writes: hand 'app'/'device' accepted, 'tool'/'job'/'other' refused with 403, 120/min rate limit,
  area('quiet') does NOT wake /ui/wait or move change_token, twin GET /ui/pages/PG-<id>/wait wakes immediately.
- DEVICE_PAGE exact route enforcement on enrolled devices.
- PG-<n> in files of message_owner and tell_owner (one artifact under many messages, shared 4-item limit with A-<n>,
  non-keeper/ended/versionless refused, reply/message_contact refused in plain words), report_views and mobile_chat
  exposure only while pages_open(), chat app plain line without file, and row_block_* mark updates on title/ended."""
import base64
import hashlib
import json
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

import hub
import owner_mcp
import test_mobile
from leftovers import scratch_home
from test_need_pictures import DrawsCase, KEY, MAC

DB = "test-generation"


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: DrawsCase comes from test_need_pictures/test_mobile."""
    suite = unittest.TestSuite()
    for cls in (PageRoutes,):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class PageRoutes(DrawsCase):
    """App routes under /ui/pages/, twin artifact wait, DEVICE_PAGE, message links, and triggers."""

    def setUp(self):
        super().setUp()
        # behind the wall (hub.PAGES_SHIPPED): these tests hold the conditions of an opened hub, the key and the word
        wall = patch.object(hub, "PAGES_SHIPPED", True)
        wall.start()
        self.addCleanup(wall.stop)
        self.pages_dir = Path(self.tmp.name) / "pages"
        hub.CFG["page_dir"] = str(self.pages_dir)
        self.addCleanup(hub.CFG.pop, "page_dir", None)
        with hub.PAGE_RATE_LOCK:
            hub.PAGE_WRITE_TIMES.clear()
        with hub.PAGE_CHANGES:
            hub.PAGE_CHANGE_REVS.clear()
        hub.TEAM["addresses"].update({"wes-host": "127.0.0.3", "lena-host": "127.0.0.4"})
        hub.TEAM["agents"]["wes"] = dict(role="worker", runtime="claude", machine="wes-host", can=["shell"],
                                         reports_to="lena")
        hub.TEAM["agents"]["lena"] = dict(role="lead", runtime="claude", machine="lena-host", can=["shell"])
        hub.TEAM["chat_apps"] = {
            "wa1": {"app": "whatsapp", "label": "Ops WhatsApp", "enabled": True, "agents": ["wes"]},
        }
        hub.TEAM["owner_devices"] = {"iphone": {"label": "iPhone", "address": test_mobile.PHONE}}
        self.server.machines = False

    def open_pages(self):
        self.keyed(KEY)
        self.read(source=MAC, token=KEY, draws="need_pictures,pages", present=True)
        self.assertTrue(hub.pages_open())

    def enroll_phone(self):
        phone_key = "phone-secret-token-for-pages-test"
        with hub.transaction():
            hub.DB.execute(
                "INSERT OR REPLACE INTO owner_devices(device,sha256,created,kind) VALUES(?,?,?,?)",
                ("iphone", hashlib.sha256(phone_key.encode()).hexdigest(), hub.now(), "iphone"),
            )
        return phone_key

    def raw_call(self, path, body=None, source=MAC, token=KEY, headers=None, method=None):
        hdrs = {}
        if source:
            hdrs["X-Test-Source"] = source
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        if headers:
            hdrs.update(headers)
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8") if isinstance(body, (dict, list)) else body
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers=hdrs,
            method=method or ("POST" if body is not None else "GET"),
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10) as r:
                return r.status, dict(r.headers.items()), r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers.items()), e.read()

    def json_call(self, path, body=None, source=MAC, token=KEY, headers=None, method=None):
        code, hdrs, raw = self.raw_call(path, body=body, source=source, token=token, headers=headers, method=method)
        return code, hdrs, json.loads(raw.decode("utf-8"))

    def seed_artifact(self, keeper="wes", name="sales-board", title="Sales Board", files=None, lists=None, ended=None):
        """Insert a valid artifact with files on disk and declared lists."""
        if files is None:
            files = {
                "index.html": b'<!doctype html><script src="assets/app.js"></script><script>window.x=1<2;</script>',
                "assets/app.js": b"console.log('hi');",
                "style.css": b"body{margin:0}",
            }
        if lists is None:
            lists = {
                "notes": ("open", "text", {}),
                "votes": ("open", "number", {}),
                "events": ("log", "text", {}),
                "items": ("agent", "text", {}),
            }
        t0 = hub.now()
        written = []
        total = 0
        for rel, data in sorted(files.items()):
            sha = hub.page_write(data)
            written.append((rel, sha, len(data)))
            total += len(data)
        with hub.LOCK, hub.transaction():
            pid = hub.DB.execute(
                "INSERT INTO pages(keeper,name,title,created,updated,ended,current_version) VALUES(?,?,?,?,?,?,1)",
                (keeper, name, title, t0, t0, ended),
            ).lastrowid
            vid = hub.DB.execute(
                "INSERT INTO page_versions(page,version,total_bytes,own_bytes,own_files,made_by,created) "
                "VALUES(?,1,?,?,?,NULL,?)",
                (pid, total, total, len(written), t0),
            ).lastrowid
            for rel, sha, sz in written:
                hub.DB.execute("INSERT INTO page_files(version_id,path,sha256,size) VALUES(?,?,?,?)",
                               (vid, rel, sha, sz))
            for lname, (kind, vtype, spec) in lists.items():
                hub.DB.execute(
                    "INSERT INTO page_lists(page,name,kind,value_type,spec,revision) VALUES(?,?,?,?,?,0)",
                    (pid, lname, kind, vtype, json.dumps(spec, sort_keys=True, separators=(",", ":"))),
                )
        return pid

    def test_dormant_and_keyless_refusals_and_ui_features(self):
        """Keyless hub returns 409 'this hub keeps no key of the owner's computer'; keyed hub with pages_open() False
        returns 409 dormant refusal and omits 'pages' from ui_features(); once open, 'pages' appears."""
        pid = self.seed_artifact()
        # 1. Keyless hub
        self.assertNotIn("pages", hub.ui_features())
        for path in (f"/ui/pages?db={DB}", f"/ui/pages/PG-{pid}?db={DB}",
                     f"/ui/pages/PG-{pid}/files/index.html?db={DB}",
                     f"/ui/pages/PG-{pid}/rows?db={DB}", f"/ui/pages/PG-{pid}/wait?db={DB}&wait=0"):
            code, _, body = self.json_call(path, token=None)
            self.assertEqual(code, 409, (path, body))
            self.assertEqual(body["error"], "this hub keeps no key of the owner's computer", path)
        code, _, body = self.json_call(
            f"/ui/pages/PG-{pid}/rows", body={"db": DB, "list": "notes", "op": "put", "key": "k1", "value": "hi"},
            token=None, headers={"X-Fleet-Client": "founderizer-swift/0.1"})
        self.assertEqual(code, 409)
        self.assertEqual(body["error"], "this hub keeps no key of the owner's computer")

        # 2. Keyed hub, but computer does not draw 'pages' yet (dormant)
        self.keyed(KEY)
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)
        self.assertFalse(hub.pages_open())
        state_code, _, state = self.json_call("/ui/state")
        self.assertEqual(state_code, 200)
        self.assertNotIn("pages", state["ui_features"])
        for path in (f"/ui/pages?db={DB}", f"/ui/pages/PG-{pid}?db={DB}",
                     f"/ui/pages/PG-{pid}/files/index.html?db={DB}",
                     f"/ui/pages/PG-{pid}/rows?db={DB}", f"/ui/pages/PG-{pid}/wait?db={DB}&wait=0"):
            code, _, body = self.json_call(path)
            self.assertEqual(code, 409, (path, body))
            self.assertEqual(body["error"], hub.PAGES_CLOSED_WORDS, path)
        code, _, body = self.json_call(
            f"/ui/pages/PG-{pid}/rows", body={"db": DB, "list": "notes", "op": "put", "key": "k1", "value": "hi"},
            headers={"X-Fleet-Client": "founderizer-swift/0.1"})
        self.assertEqual(code, 409)
        self.assertEqual(body["error"], hub.PAGES_CLOSED_WORDS)

        # 3. Open pages_open() -> 'pages' enters ui_features()
        self.open_pages()
        _, _, state = self.json_call("/ui/state")
        self.assertIn("pages", state["ui_features"])
        # Stale/missing db returns 409
        code, _, _ = self.json_call("/ui/pages?db=wrong")
        self.assertEqual(code, 409)

    def test_list_metadata_script_hashes_and_h12_sandbox_file_headers(self):
        """GET /ui/pages, GET /ui/pages/PG-<id> (manifest + inline script_hashes), and GET /ui/pages/PG-<id>/files/
        with exact H12 headers and strict page_files containment."""
        self.open_pages()
        script_a = "window.x=1<2;"
        script_b = "console.log('second');"
        html_bytes = (
            f'<!doctype html><script src="assets/app.js">ignored()</script>'
            f'<script>{script_a}</script><script type="module">{script_b}</script>'
        ).encode("utf-8")
        js_bytes = b"export const v = 42;\n"
        pid1 = self.seed_artifact(
            keeper="wes", name="board-a", title="Board A",
            files={"index.html": html_bytes, "assets/app.js": js_bytes},
        )
        pid2 = self.seed_artifact(keeper="lena", name="board-b", title="Board B")

        # List all and filtered by ?agent=
        code, _, listed = self.json_call(f"/ui/pages?db={DB}")
        self.assertEqual(code, 200)
        self.assertEqual({p["id"] for p in listed["pages"]}, {f"PG-{pid1}", f"PG-{pid2}"})
        code, _, wes_only = self.json_call(f"/ui/pages?db={DB}&agent=wes")
        self.assertEqual(code, 200)
        self.assertEqual([p["id"] for p in wes_only["pages"]], [f"PG-{pid1}"])
        self.assertEqual(wes_only["pages"][0]["title"], "Board A")
        self.assertEqual(wes_only["pages"][0]["keeper"], "wes")
        self.assertEqual(wes_only["pages"][0]["current_version"], 1)

        # Metadata + script_hashes + file manifest
        code, _, meta = self.json_call(f"/ui/pages/PG-{pid1}?db={DB}")
        self.assertEqual(code, 200)
        self.assertEqual(meta["id"], f"PG-{pid1}")
        self.assertEqual(meta["version"]["version"], 1)
        self.assertEqual(meta["version"]["own_files"], 2)
        want_hashes = [
            "sha256-" + base64.b64encode(hashlib.sha256(script_a.encode()).digest()).decode("ascii"),
            "sha256-" + base64.b64encode(hashlib.sha256(script_b.encode()).digest()).decode("ascii"),
        ]
        self.assertEqual(meta["script_hashes"], want_hashes)
        by_path = {f["path"]: f for f in meta["files"]}
        self.assertEqual(set(by_path), {"index.html", "assets/app.js", "kit/kit.css", "kit/kit.js"})
        self.assertTrue(by_path["kit/kit.js"]["kit"])
        self.assertTrue(by_path["kit/kit.css"]["kit"])
        self.assertEqual(by_path["index.html"]["mime"], "text/html; charset=utf-8")
        self.assertEqual(by_path["index.html"]["type"], "html")
        self.assertEqual(by_path["index.html"]["sha256"], hashlib.sha256(html_bytes).hexdigest())
        self.assertEqual(by_path["index.html"]["script_hashes"], want_hashes)
        self.assertEqual(by_path["assets/app.js"]["mime"], "application/javascript; charset=utf-8")
        self.assertEqual(by_path["assets/app.js"]["script_hashes"], [])
        self.assertEqual({l["name"] for l in meta["lists"]}, {"notes", "votes", "events", "items"})

        # File download with exact H12 sandbox headers
        code, hdrs, raw = self.raw_call(f"/ui/pages/PG-{pid1}/files/assets/app.js?db={DB}")
        self.assertEqual(code, 200)
        self.assertEqual(raw, js_bytes)
        low = {k.lower(): v for k, v in hdrs.items()}
        self.assertEqual(low["content-type"], "application/octet-stream")
        self.assertEqual(low["content-disposition"], 'attachment; filename="app.js"')
        self.assertEqual(low["content-security-policy"], "sandbox")
        self.assertEqual(low["x-content-type-options"], "nosniff")
        self.assertEqual(low["cache-control"], "no-store")
        self.assertEqual(low["x-fleet-sha256"], hashlib.sha256(js_bytes).hexdigest())

        # Path not in page_files or invalid path -> 404
        for bad in ("missing.js", "../etc/passwd", "AGENTS.md"):
            code, _, _ = self.json_call(f"/ui/pages/PG-{pid1}/files/{bad}?db={DB}")
            self.assertEqual(code, 404, bad)

    def test_row_writes_hand_enforcement_rate_limit_quiet_and_twin_wait(self):
        """POST /ui/pages/PG-<id>/rows accepts only hand 'app' or 'device', refuses tool/job/other with 403, enforces
        120/min rate limit, commits inside area('quiet') without waking /ui/wait, and wakes twin /ui/pages/.../wait."""
        self.open_pages()
        phone_key = self.enroll_phone()
        pid = self.seed_artifact()
        self.assertIn("/ui/pages/{}/rows", owner_mcp.NOT_TOOLS)

        # Disallowed hands -> 403
        for label, extra in (
            ("founderizer-cli/1.0", {}),
            ("founderizer-mcp/1.0", {}),
            ("founderizer-swift/1.0", {"X-Fleet-Session": "claude-code/sess-1"}),
            ("founderizer-release/1.0", {}),
            ("curl/8.7.1", {}),
            ("", {}),
        ):
            hdrs = {"X-Fleet-Client": label, **extra} if label else dict(extra)
            code, _, body = self.json_call(
                f"/ui/pages/PG-{pid}/rows",
                body={"db": DB, "list": "notes", "op": "put", "key": "k1", "value": "nope"},
                headers=hdrs,
            )
            self.assertEqual(code, 403, (label, extra, body))

        # Allowed hand 'app' writes row inside area('quiet'): change_token() must NOT move!
        token_before_state = hub.change_token()
        _, _, init_rows = self.json_call(f"/ui/pages/PG-{pid}/rows?db={DB}")
        wait_token = init_rows["token"]

        # Start twin /ui/pages/PG-<id>/wait in background; it must wake on row write
        woke = {}
        def do_wait():
            t0 = time.monotonic()
            c, _, b = self.json_call(f"/ui/pages/PG-{pid}/wait?db={DB}&since={wait_token}&wait=5")
            woke["elapsed"] = time.monotonic() - t0
            woke["code"] = c
            woke["body"] = b

        wt = threading.Thread(target=do_wait, daemon=True)
        wt.start()
        time.sleep(0.1)

        code, _, written = self.json_call(
            f"/ui/pages/PG-{pid}/rows",
            body={"db": DB, "list": "notes", "op": "put", "key": "k1", "value": "from-mac"},
            headers={"X-Fleet-Client": "founderizer-swift/1.0"},
        )
        self.assertEqual(code, 200, written)
        self.assertEqual(written["list_revision"], 1)
        self.assertEqual(written["revision"], 1)
        # /ui/wait token MUST NOT have moved (area('quiet'))!
        self.assertEqual(hub.change_token(), token_before_state)

        wt.join(timeout=4.0)
        self.assertFalse(wt.is_alive(), "twin /ui/pages/PG-<id>/wait did not wake on row write")
        self.assertEqual(woke["code"], 200)
        self.assertLess(woke["elapsed"], 2.5)
        self.assertNotEqual(woke["body"]["token"], wait_token)
        self.assertEqual(woke["body"]["revision"], 1)

        # Enrolled device with hand 'device' can write too (and strike its own log row)
        code, _, dev_add = self.json_call(
            f"/ui/pages/PG-{pid}/rows",
            body={"db": DB, "list": "events", "op": "add", "key": "e1", "value": "from-phone"},
            source=test_mobile.PHONE, token=phone_key,
            headers={"X-Fleet-Client": "founderizer-ios/1.0"},
        )
        self.assertEqual(code, 200, dev_add)
        code, _, dev_strike = self.json_call(
            f"/ui/pages/PG-{pid}/rows",
            body={"db": DB, "list": "events", "op": "strike", "key": "e1"},
            source=test_mobile.PHONE, token=phone_key,
            headers={"X-Fleet-Client": "founderizer-ios/1.0"},
        )
        self.assertEqual(code, 200, dev_strike)

        # Agent-only list refused for owner (403)
        code, _, _ = self.json_call(
            f"/ui/pages/PG-{pid}/rows",
            body={"db": DB, "list": "items", "op": "put", "key": "i1", "value": "x"},
            headers={"X-Fleet-Client": "founderizer-swift/1.0"},
        )
        self.assertEqual(code, 403)

        # Read rows back (all and filtered ?list=notes)
        code, _, rows_all = self.json_call(f"/ui/pages/PG-{pid}/rows?db={DB}")
        self.assertEqual(code, 200)
        self.assertEqual(rows_all["lists"]["notes"][0]["value"], "from-mac")
        self.assertEqual(rows_all["lists"]["notes"][0]["hand"], "app")
        self.assertTrue(rows_all["lists"]["events"][0]["struck"])
        self.assertEqual(rows_all["lists"]["events"][0]["hand"], "device")
        code, _, rows_one = self.json_call(f"/ui/pages/PG-{pid}/rows?db={DB}&list=notes")
        self.assertEqual(code, 200)
        self.assertEqual(list(rows_one["lists"].keys()), ["notes"])

        # Rate limit: 120 writes/min per artifact per app -> 121st gets 429
        with hub.PAGE_RATE_LOCK:
            hub.PAGE_WRITE_TIMES[(pid, hub.DRAWS_COMPUTER)] = hub.collections.deque(
                [hub.now()] * hub.PAGE_WRITE_RATE_LIMIT
            )
        code, _, limited = self.json_call(
            f"/ui/pages/PG-{pid}/rows",
            body={"db": DB, "list": "notes", "op": "put", "key": "k2", "value": "over"},
            headers={"X-Fleet-Client": "founderizer-swift/1.0"},
        )
        self.assertEqual(code, 429, limited)

    def test_device_page_exact_routes(self):
        """DEVICE_PAGE admits only the exact artifact read/file/rows/wait routes on an enrolled device and refuses
        every other path or method under /ui/pages/ with 403 device_not_allowed."""
        self.open_pages()
        phone_key = self.enroll_phone()
        pid = self.seed_artifact()
        for method, path in (
            ("GET", f"/ui/pages?db={DB}"),
            ("GET", f"/ui/pages/PG-{pid}?db={DB}"),
            ("GET", f"/ui/pages/PG-{pid}/files/index.html?db={DB}"),
            ("GET", f"/ui/pages/PG-{pid}/rows?db={DB}"),
            ("GET", f"/ui/pages/PG-{pid}/wait?db={DB}&wait=0"),
        ):
            code, _, _ = self.raw_call(path, source=test_mobile.PHONE, token=phone_key, method=method)
            self.assertEqual(code, 200, (method, path))
        for method, path in (
            ("POST", "/ui/pages"),
            ("POST", f"/ui/pages/PG-{pid}"),
            ("GET", f"/ui/pages/PG-{pid}/other"),
            ("POST", f"/ui/pages/PG-{pid}/wait"),
            ("DELETE", f"/ui/pages/PG-{pid}/rows"),
            ("GET", f"/ui/pages/PG-{pid}/files/..%2Fsecret"),
            ("GET", f"/ui/pages/PG-{pid}/files/../secret"),
        ):
            self.assertFalse(hub.device_may(path, method), (method, path))
        for method, path in (
            ("GET", "/ui/pages"),
            ("GET", f"/ui/pages/PG-{pid}"),
            ("GET", f"/ui/pages/PG-{pid}/files/index.html"),
            ("GET", f"/ui/pages/PG-{pid}/files/assets/app.js"),
            ("GET", f"/ui/pages/PG-{pid}/rows"),
            ("POST", f"/ui/pages/PG-{pid}/rows"),
            ("GET", f"/ui/pages/PG-{pid}/wait"),
        ):
            self.assertTrue(hub.device_may(path, method), (method, path))

    def test_messages_pg_links_chat_apps_views_and_refusals(self):
        """PG-<n> in files of message_owner/tell_owner: one artifact under multiple messages, non-keeper/ended
        refused, reply/message_contact refused in plain words, report_views/mobile_chat expose pages only while open,
        chat app gets one plain line and no file."""
        pid = self.seed_artifact(keeper="wes", name="q4-board", title="Q4 Revenue")
        ended_pid = self.seed_artifact(keeper="wes", name="old-board", title="Old Board", ended=hub.now())
        lena_pid = self.seed_artifact(keeper="lena", name="lena-board", title="Lena Board")
        chat_ctx = (DB, "owner-chat", "1")

        # Dormant: PG-<n> in message_owner is refused
        self.keyed(KEY)
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)
        out, err = hub.call_tool(
            "wes", "message_owner",
            {"request_id": str(uuid.uuid4()), "text": "Look", "files": [f"PG-{pid}"]}, chat_ctx)
        self.assertTrue(err, out)
        self.assertIn("not open", out.lower())

        # Open pages
        self.open_pages()

        # Non-keeper and ended artifact refused
        out, err = hub.call_tool(
            "wes", "message_owner",
            {"request_id": str(uuid.uuid4()), "text": "Bad", "files": [f"PG-{lena_pid}"]}, chat_ctx)
        self.assertTrue(err, out)
        self.assertIn("keeper", out.lower())
        out, err = hub.call_tool(
            "wes", "message_owner",
            {"request_id": str(uuid.uuid4()), "text": "Ended", "files": [f"PG-{ended_pid}"]}, chat_ctx)
        self.assertTrue(err, out)
        self.assertIn("ended", out.lower())

        # reply and message_contact refuse PG-<n> in plain words
        with self.assertRaises(hub.ToolError) as ctx_r:
            hub.t_reply("wes", {"in_reply_to": "CM-1", "text": "Hi", "files": [f"PG-{pid}"]})
        self.assertIn("message_owner", str(ctx_r.exception))
        self.assertIn("tell_owner", str(ctx_r.exception))
        with self.assertRaises(hub.ToolError) as ctx_c:
            hub.t_message_contact("wes", {"task_id": "T-1", "text": "Hi", "files": [f"PG-{pid}"]})
        self.assertIn("message_owner", str(ctx_c.exception))
        self.assertIn("tell_owner", str(ctx_c.exception))

        # Shared 4-item limit across A- and PG-
        out_five, err = hub.call_tool(
            "wes", "message_owner",
            {"request_id": str(uuid.uuid4()), "text": "Too many",
             "files": [f"PG-{pid}", "A-1", "A-2", "A-3", "A-4"]}, chat_ctx)
        self.assertTrue(err, out_five)
        self.assertIn("at most 4", out_five)

        # Link PG-<pid> in a first message_owner (going to a WhatsApp owner route -> plain line, no file!)
        req1 = str(uuid.uuid4())
        t0 = hub.now() - 10
        with hub.LOCK, hub.transaction():
            ev1 = hub.DB.execute(
                "INSERT INTO events(agent,kind,task,text,created,extra,read_at) VALUES('wes','chat',NULL,'status?',?,'{}',?)",
                (t0, t0 + 1),
            ).lastrowid
            hub.DB.execute(
                "INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient,origin) "
                "VALUES(?,'message','status?',?,?,'whatsapp','wes',?)",
                (req1, ev1, t0, json.dumps({"app": "whatsapp", "account": "wa1", "chat": "c-1", "id": "m-1",
                                            "sender": "owner-wa"})),
            )
            hub.DB.execute("INSERT OR IGNORE INTO owner_handles(app,id,linked) VALUES('whatsapp','owner-wa',?)", (t0,))

        raw1, err = hub.call_tool(
            "wes", "message_owner",
            {"request_id": str(uuid.uuid4()), "text": "Here is the board.", "files": [f"PG-{pid}"]}, chat_ctx)
        self.assertFalse(err, raw1)
        res1 = json.loads(raw1)
        self.assertTrue(res1["ok"])
        self.assertEqual(res1["files"], [f"PG-{pid}"])
        rid1 = res1["report"]

        # Verify chat app outbound message has one plain line with title and NO files
        out_row = hub.q1("SELECT text, files FROM chat_out WHERE report=?", (rid1,))
        self.assertIsNotNone(out_row)
        self.assertEqual(out_row["text"], f"Here is the board.\nArtifact: Q4 Revenue (PG-{pid})")
        self.assertIsNone(out_row["files"])

        # Same artifact linked a SECOND time via tell_owner (one artifact under many messages!)
        res2, err = hub.call_tool(
            "wes", "tell_owner",
            {"in_reply_to": req1, "text": "Updated numbers.", "about": "Q4", "files": [f"PG-{pid}"]}, chat_ctx)
        self.assertFalse(err, res2)
        self.assertIn("added to the owner's wes chat", res2)
        self.assertIn(f"PG-{pid}", res2)
        links = hub.q("SELECT report FROM page_links WHERE page=? ORDER BY report", (pid,))
        self.assertEqual(len(links), 2)

        # Exposed in /ui/state (report_views) and /ui/mobile/chat/wes (mobile_chat) while pages_open() is True
        _, _, state = self.json_call("/ui/state")
        by_rid = {r["id"]: r for r in state["reports"]}
        self.assertEqual(by_rid[rid1]["pages"][0]["id"], f"PG-{pid}")
        self.assertEqual(by_rid[rid1]["pages"][0]["title"], "Q4 Revenue")
        _, _, mchat = self.json_call(f"/ui/mobile/chat/wes?db={DB}")
        m_reports = {i["id"]: i for i in mchat["items"] if i["kind"] == "report"}
        self.assertEqual(m_reports[rid1]["pages"][0]["id"], f"PG-{pid}")

        # Once dormant again (computer stops advertising 'pages'), 'pages' disappears from state and mobile_chat!
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)
        self.assertFalse(hub.pages_open())
        _, _, closed_state = self.json_call("/ui/state")
        closed_by_rid = {r["id"]: r for r in closed_state["reports"]}
        self.assertNotIn("pages", closed_by_rid[rid1])
        _, _, closed_mchat = self.json_call(f"/ui/mobile/chat/wes?db={DB}")
        closed_m = {i["id"]: i for i in closed_mchat["items"] if i["kind"] == "report"}
        self.assertNotIn("pages", closed_m[rid1])
