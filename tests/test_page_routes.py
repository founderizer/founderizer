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
  exposure only while pages_open(), the chat app's copy unchanged and without file, and row_block_* mark
  updates on title/ended."""
import base64
import hashlib
import json
import re
import sys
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
from test_page_tools import planned

DB = "test-generation"


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: DrawsCase comes from test_need_pictures/test_mobile."""
    suite = unittest.TestSuite()
    for cls in (PageRoutes, PageReads):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class PageCase(DrawsCase):
    """The hub of the artifact tests behind the wall, and their reads and writes. No test of its own: PageRoutes and
    PageReads each take it, so that a run of one class by its name runs none of the other's tests (reader A's N5)."""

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

    def drawing_phone(self):
        """An enrolled phone whose app says that it draws artifacts: each route under /ui/pages asks the app that calls
        (pages_for)."""
        phone_key = self.enroll_phone()
        self.read(source=test_mobile.PHONE, token=phone_key, draws="pages", path="/ui/mobile")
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
                "INSERT INTO page_versions(page,version,total_bytes,own_bytes,own_files,made_by,created,kit_sha256) "
                "VALUES(?,1,?,?,?,NULL,?,?)",
                (pid, total, total, len(written), t0, hub.page_kit_sha256()),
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


class PageRoutes(PageCase):
    """App routes under /ui/pages/, twin artifact wait, DEVICE_PAGE, message links, and triggers."""

    def test_dormant_and_keyless_refusals_and_ui_features(self):
        """Keyless hub returns 409 'this hub keeps no key of the owner's computer'; keyed hub with pages_open() False
        returns 409 dormant refusal and omits 'pages' from ui_features(); once open, 'pages' appears. Closed again (the
        Mac stops saying "pages": an older build, a new key), each route under /ui/pages gives the closed answer and
        a row write writes nothing. Bug: a route that served once while open keeps serving after the close."""
        pid = self.seed_artifact()
        # 1. Keyless hub
        self.assertNotIn("pages", hub.ui_features())
        for path in (f"/ui/pages?db={DB}", f"/ui/pages/PG-{pid}?db={DB}",
                     f"/ui/pages/PG-{pid}/files/index.html?db={DB}",
                     f"/ui/pages/PG-{pid}/rows?db={DB}", f"/ui/pages/PG-{pid}/wait?db={DB}&wait=0"):
            code, _, body = self.json_call(path, token=None)
            self.assertEqual(code, 409, (path, body))
            self.assertEqual(body["error"], "Founderizer has no saved key for the owner's computer.", path)
        code, _, body = self.json_call(
            f"/ui/pages/PG-{pid}/rows", body={"db": DB, "list": "notes", "op": "put", "key": "k1", "value": "hi"},
            token=None, headers={"X-Fleet-Client": "founderizer-swift/0.1"})
        self.assertEqual(code, 409)
        self.assertEqual(body["error"], "Founderizer has no saved key for the owner's computer.")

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
        paths = (f"/ui/pages?db={DB}", f"/ui/pages?db={DB}&agent=wes", f"/ui/pages/PG-{pid}?db={DB}",
                 f"/ui/pages/PG-{pid}/files/index.html?db={DB}", f"/ui/pages/PG-{pid}/rows?db={DB}",
                 f"/ui/pages/PG-{pid}/wait?db={DB}&wait=0")
        for path in paths:
            code, _, body = self.raw_call(path)
            self.assertEqual(code, 200, (path, body))

        # 4. Closed again: every route gives the closed answer, and a row write writes nothing
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)
        self.assertFalse(hub.pages_open())
        _, _, state = self.json_call("/ui/state")
        self.assertNotIn("pages", state["ui_features"])
        for path in paths:
            code, _, body = self.json_call(path)
            self.assertEqual((code, body.get("error")), (409, hub.PAGES_CLOSED_WORDS), path)
        code, _, body = self.json_call(
            f"/ui/pages/PG-{pid}/rows", body={"db": DB, "list": "notes", "op": "put", "key": "k1", "value": "hi"},
            headers={"X-Fleet-Client": "founderizer-swift/0.1"})
        self.assertEqual((code, body.get("error")), (409, hub.PAGES_CLOSED_WORDS))
        self.assertEqual(hub.q("SELECT * FROM page_rows WHERE page=?", (pid,)), [])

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
        # The words name the file as the file and the page as the page
        _, _, said = self.json_call(f"/ui/pages/PG-{pid1}/files/missing.js?db={DB}")
        self.assertEqual(said["error"], f"File missing.js is missing from PG-{pid1}.")

    def test_row_writes_hand_enforcement_rate_limit_quiet_and_twin_wait(self):
        """POST /ui/pages/PG-<id>/rows accepts only hand 'app' or 'device', refuses tool/job/other with 403, enforces
        120/min rate limit, commits inside area('quiet') without waking /ui/wait, and wakes twin /ui/pages/.../wait."""
        self.open_pages()
        phone_key = self.drawing_phone()
        pid = self.seed_artifact()
        for route in ("rows", "controls", "press"):
            self.assertIn(f"/ui/pages/{{}}/{route}", owner_mcp.NOT_TOOLS)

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
        # C4: /ui/health counts the twin's waits beside GET /ui/wait's, since each holds a thread of the hub. The bug:
        # a hub full of artifact waits shows no wait at all.
        for _ in range(100):
            _, _, health = self.json_call(f"/ui/health?db={DB}")
            if health["changes"]["page_waiting"]:
                break
            time.sleep(0.02)
        self.assertEqual((health["changes"]["page_waiting"], health["changes"]["waiting"]), (1, 0), health["changes"])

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
        self.assertEqual(self.json_call(f"/ui/health?db={DB}")[2]["changes"]["page_waiting"], 0)    # it ended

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

        # A number of 400 digits is refused with the plain words of a number list, never a 500. Bug: math.isfinite
        # raises OverflowError on an int that no float holds, and the route ends in an error of the hub.
        raw = ('{"db": "%s", "list": "votes", "op": "put", "key": "v1", "value": %s}' % (DB, "9" * 400)).encode()
        code, _, huge = self.json_call(f"/ui/pages/PG-{pid}/rows", body=raw,
                                       headers={"X-Fleet-Client": "founderizer-swift/1.0"})
        self.assertEqual((code, huge["error"]), (400, "List votes requires a finite number."))
        # A lone surrogate in a value (JSON "\ud800") has no UTF-8: the plain refusal, never a 500 (readers A N6, B S1).
        # Bug: the byte check encodes the value and raises UnicodeEncodeError, which no refusal of the route catches.
        raw = ('{"db": "%s", "list": "notes", "op": "put", "key": "n9", "value": "\\ud800"}' % DB).encode()
        code, _, lone = self.json_call(f"/ui/pages/PG-{pid}/rows", body=raw,
                                       headers={"X-Fleet-Client": "founderizer-swift/1.0"})
        self.assertEqual((code, lone["error"]), (400, "value must be valid JSON."))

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
        self.assertEqual([rows_all["lists"]["notes"][0][k] for k in ("channel", "hand")], ["page", None])
        self.assertTrue(rows_all["lists"]["events"][0]["struck"])
        self.assertEqual([rows_all["lists"]["events"][0][k] for k in ("channel", "hand")], ["page", None])
        code, _, rows_one = self.json_call(f"/ui/pages/PG-{pid}/rows?db={DB}&list=notes")
        self.assertEqual(code, 200)
        self.assertEqual(list(rows_one["lists"].keys()), ["notes"])
        # A row and a version that a person's session wrote give that person's id. Bug (Vault's MUST 1 of the hub
        # piece): the answer holds `by` alone, "keeper", and the owner reads a customer's words as the agent's.
        hub.q("INSERT INTO page_rows(page,list,key,value,by,hand,made_by,updated,revision,struck) "
              "VALUES(?,'items','a1','\"hi\"','keeper',NULL,7,1,1,0)", (pid,))
        hub.q("UPDATE page_versions SET made_by=7 WHERE page=?", (pid,))
        code, _, rows_all = self.json_call(f"/ui/pages/PG-{pid}/rows?db={DB}")
        self.assertEqual([(r["by"], r["made_by"]) for name in ("items", "notes") for r in rows_all["lists"][name]],
                         [("keeper", 7), ("owner", None)])
        code, _, meta = self.json_call(f"/ui/pages/PG-{pid}?db={DB}")
        self.assertEqual(meta["version"]["made_by"], 7)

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

    def test_a_row_writes_status_comes_with_its_refusal_never_from_the_title(self):
        """POST /ui/pages/PG-<id>/rows answers each refusal with the status that comes with it (PageRefused), never one
        that it finds in the words: since the words name the artifact by its title, a title that holds "Revision
        conflict", "does not exist", "may not write" and "has ended" still gives 413 at the row limit; the other
        refusals keep theirs; and a removed artifact, which has no lists, answers 409 "has ended", never 404 "has no
        list" (round 2, readers A S2 and B S1, A N2). Bugs: the route picks 409, 404 or 403 from the keeper's chosen
        title, and an app takes a full live artifact for ended or gone."""
        self.open_pages()
        title = "Revision conflict log: what does not exist, what we may not write, and why it has ended"
        pid = self.seed_artifact(title=title)
        app = {"X-Fleet-Client": "founderizer-swift/1.0"}

        def write(**fields):
            code, _, said = self.json_call(f"/ui/pages/PG-{pid}/rows", body={"db": DB, "list": "notes", "op": "put",
                                                                             "key": "k1", **fields}, headers=app)
            return code, said.get("error")
        self.assertEqual(write(value="hi"), (200, None))
        with patch.object(hub, "PAGE_ROWS_MAX", hub.page_entry_size("notes", "k1", '"hi"') + 10):
            code, words = write(key="k2", value="x" * 50)
        self.assertEqual(code, 413, words)
        self.assertTrue(words.startswith(f'The rows of the artifact "{title}" would exceed'), words)
        secret = "tok-row-status-value-24680"
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
                ("test-secret", "rs1", hashlib.sha256(("rs1" + secret).encode()).hexdigest(), len(secret), ""))
        for fields, status, start in (
                ({"value": "again", "revision": 99}, 409, "Revision conflict on notes/k1"),
                ({"list": "items", "value": "x"}, 403, "Only the keeper (wes) may write the agent list items."),
                ({"op": "remove", "key": "gone"}, 404, "Row gone does not exist in notes."),
                ({"value": f"the key is {secret}"}, 422, "Blocked: this value contains a saved login."),
                ({"op": "strike"}, 400, "op='strike' is only for log lists"),
                ({"value": "x" * (hub.PAGE_ROW_MAX + 1)}, 413, "Row value is too large")):
            code, words = write(**fields)
            self.assertEqual(code, status, words)
            self.assertTrue(words.startswith(start), words)
        # No refusal gives back a text of the title that was registered as a login after the version was kept
        hub.q("UPDATE pages SET title=? WHERE id=?", (f"Log {secret}", pid))
        with patch.object(hub, "PAGE_ROWS_MAX", hub.page_entry_size("notes", "k1", '"hi"') + 10):
            said = [write(key="k2", value="x" * 50)]
        said.append(write(list="gone", value="x"))
        ended = f"The artifact {json.dumps(title)} has ended and takes no writes."
        hub.q("UPDATE pages SET ended=? WHERE id=?", (hub.now() - 10, pid))
        said.append(write(value="late"))
        self.assertEqual([code for code, _ in said], [413, 404, 409])
        self.assertNotIn(secret, str(said))
        self.assertIn(f"{hub.MASK}\" has ended and takes no writes.", said[-1][1])    # only the login goes
        hub.q("UPDATE pages SET title=? WHERE id=?", (title, pid))
        self.assertEqual(write(value="late"), (409, ended))
        with hub.LOCK, hub.transaction():
            self.assertTrue(hub.page_remove(pid, hub.now(), hub.now()))
        self.assertEqual(hub.q("SELECT name FROM page_lists WHERE page=?", (pid,)), [])
        self.assertEqual(write(value="later"), (409, ended))

    def test_wait_token_never_comes_back_after_the_map_forgets_an_artifact(self):
        """A wait token of an artifact is never given again for a later state of it, also after the bounded map of
        changes forgot the artifact, so the app's wait that holds a token wakes at the next change. Bug: a count of
        each artifact's own changes starts again at 0 when the map drops the artifact, gives "<boot>.1" again after
        2,048 other artifacts changed, and the app's wait that holds "<boot>.1" sleeps through the change."""
        self.open_pages()
        pid = self.seed_artifact()
        with hub.PAGE_CHANGES:
            hub.PAGE_CHANGE_REVS.clear()
        with patch.object(hub, "PAGE_CHANGE_MAX", 2):
            held = hub.page_notify(pid)                         # the app reads this token
            for other in (pid + 100, pid + 101):                # two other artifacts change: the map forgets this one
                hub.page_notify(other)
            self.assertNotIn(pid, hub.PAGE_CHANGE_REVS)
            self.assertEqual(hub.page_rev_current(pid), held)   # forgotten with no change: the app's wait sleeps on
            hub.page_notify(pid)                                # then it changes once
        self.assertNotEqual(hub.page_rev_current(pid), held)
        t0 = time.monotonic()
        code, _, body = self.json_call(f"/ui/pages/PG-{pid}/wait?db={DB}&since={held}&wait=5")
        self.assertEqual(code, 200, body)
        self.assertLess(time.monotonic() - t0, 2.5)
        self.assertNotEqual(body["token"], held)

    def test_twin_token_is_read_before_the_rows_and_a_write_answers_its_own(self):
        """The token that a GET of an artifact gives is read before its rows, and a row write answers the token of its
        own change, so the app's wait with that token wakes for each write that the app has not read. Bugs: a GET
        reads the rows, a write lands, then the GET reads the token of after that write, so the app holds rows without
        the write and a token that says it has it, and its wait sleeps through it; a POST reads the token after it
        gave LOCK back, and so answers the token of a write that landed then."""
        self.open_pages()
        pid = self.seed_artifact()
        real_read, real_notify, real_current = hub.db_read, hub.page_notify, hub.page_rev_current
        landed, notified = [], []

        def write_between(key):
            landed.append(key)
            with hub.LOCK:
                hub.page_write_row(hub.q1("SELECT * FROM pages WHERE id=?", (pid,)),
                                   hub.q1("SELECT * FROM page_lists WHERE page=? AND name='notes'", (pid,)),
                                   "put", key, "between", "owner", "app", None)

        def read_then_write(sql, args=()):
            rows = real_read(sql, args)
            if "FROM page_rows" in sql and not landed:
                write_between("k-get")              # a write lands just after the GET read the rows
            return rows
        with patch.object(hub, "db_read", read_then_write):
            code, _, got = self.json_call(f"/ui/pages/PG-{pid}/rows?db={DB}")
        self.assertEqual(code, 200, got)
        self.assertEqual(landed, ["k-get"])
        self.assertEqual(got["lists"]["notes"], [])     # the rows of before the write, and a token of before it too:
        t0 = time.monotonic()
        code, _, woke = self.json_call(f"/ui/pages/PG-{pid}/wait?db={DB}&since={got['token']}&wait=5")
        self.assertEqual(code, 200, woke)
        self.assertLess(time.monotonic() - t0, 2.5)     # the app's wait wakes at once and it reads again
        self.assertNotEqual(woke["token"], got["token"])

        def notify(page_id):
            notified.append(real_notify(page_id))
            return notified[-1]

        def current_after_another(page_id):
            if len(notified) == 1:
                write_between("k-post")             # another write lands as the POST gives LOCK back
            return real_current(page_id)
        with patch.object(hub, "page_notify", notify), patch.object(hub, "page_rev_current", current_after_another):
            code, _, wrote = self.json_call(
                f"/ui/pages/PG-{pid}/rows", body={"db": DB, "list": "notes", "op": "put", "key": "k1", "value": "mine"},
                headers={"X-Fleet-Client": "founderizer-swift/1.0"})
        self.assertEqual(code, 200, wrote)
        self.assertEqual(wrote["token"], notified[0])

    def test_artifact_routes_and_the_twin_wait_read_with_no_lock(self):
        """The artifact routes and the twin wait read the artifacts' records from a read connection of their own, with
        no LOCK: a read of a big artifact never holds the agents' tools, the tick and the other routes. Bug: the
        routes read with q under LOCK, and each app's open artifact holds every writer for each of its reads."""
        self.assertEqual(hub.wal_on(), (True, None))
        hub.readers_for(self.path)
        self.addCleanup(hub.readers_for, None)
        self.open_pages()
        pid = self.seed_artifact()
        with hub.LOCK:
            hub.page_write_row(hub.q1("SELECT * FROM pages WHERE id=?", (pid,)),
                               hub.q1("SELECT * FROM page_lists WHERE page=? AND name='notes'", (pid,)),
                               "put", "k1", "one", "owner", "app", None)
        paths = (f"/ui/pages?db={DB}", f"/ui/pages?db={DB}&agent=wes", f"/ui/pages/PG-{pid}?db={DB}",
                 f"/ui/pages/PG-{pid}/files/index.html?db={DB}", f"/ui/pages/PG-{pid}/rows?db={DB}",
                 f"/ui/pages/PG-{pid}/rows?db={DB}&list=notes", f"/ui/pages/PG-{pid}/wait?db={DB}&wait=0")

        def calls():
            return [self.raw_call(path)[0] for path in paths]
        codes, seen = test_mobile.MobileMoment.statements(self, calls)
        self.assertEqual(codes, [200] * len(paths))
        page_sql = re.compile(r"\bpage(s|_[a-z_]+)\b")
        self.assertEqual([sql for sql, held in seen if held and page_sql.search(sql)], [])
        free = [sql for sql, held in seen if not held and page_sql.search(sql)]
        for table in ("FROM pages", "FROM page_versions", "FROM page_files", "FROM page_lists", "FROM page_rows"):
            self.assertTrue(any(table in sql for sql in free), table)
        self.assertEqual(planned(self, calls), codes)       # and none reads a table of them whole

    def test_device_page_exact_routes(self):
        """DEVICE_PAGE admits only the exact artifact read/file/rows/wait routes on an enrolled device and refuses
        every other path or method under /ui/pages/ with 403 device_not_allowed."""
        self.open_pages()
        phone_key = self.drawing_phone()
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
        the chat app's copy is the text unchanged, with no line and no file."""
        pid = self.seed_artifact(keeper="wes", name="q4-board", title="Q4 Revenue")
        ended_pid = self.seed_artifact(keeper="wes", name="old-board", title="Old Board", ended=hub.now())
        lena_pid = self.seed_artifact(keeper="lena", name="lena-board", title="Lena Board")
        chat_ctx = (DB, "owner-chat", "1")

        # Dormant: PG-<n> in message_owner, reply and message_contact is refused with the words of any name that is
        # not A-<n>, as before artifacts came. Bug: a closed hub speaks of artifacts ("Artifacts are not open ...",
        # "can only be sent to the owner with message_owner"), so an agent learns of a feature that is not there.
        self.keyed(KEY)
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)
        old_words = f"files names each file as attach_file's upload named it, for example A-41, not PG-{pid}."
        out, err = hub.call_tool(
            "wes", "message_owner",
            {"request_id": str(uuid.uuid4()), "text": "Look", "files": [f"PG-{pid}"]}, chat_ctx)
        self.assertTrue(err, out)
        self.assertIn(old_words, out)
        self.assertNotIn("artifact", out.lower())
        for closed_call in (lambda: hub.t_reply("wes", {"in_reply_to": "CM-1", "text": "Hi", "files": [f"PG-{pid}"]}),
                            lambda: hub.t_message_contact("wes", {"task_id": "T-1", "text": "Hi",
                                                                  "files": [f"PG-{pid}"]})):
            with self.assertRaises(hub.ToolError) as closed:
                closed_call()
            self.assertEqual(str(closed.exception), old_words)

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

        raw1, err = planned(self, lambda: hub.call_tool(
            "wes", "message_owner",
            {"request_id": str(uuid.uuid4()), "text": "Here is the board.", "files": [f"PG-{pid}"]}, chat_ctx))
        self.assertFalse(err, raw1)
        res1 = json.loads(raw1)
        self.assertTrue(res1["ok"])
        self.assertEqual(res1["files"], [f"PG-{pid}"])
        rid1 = res1["report"]

        # The chat app's copy is the agent's text unchanged and carries no file: no line and no PG- code goes to
        # WhatsApp, Telegram or Discord, which the owner said yes to none of. Bug: a line such as
        # "Artifact: Q4 Revenue (PG-1)" is added to the copy, or the artifact's files go with it.
        out_row = hub.q1("SELECT text, files FROM chat_out WHERE report=?", (rid1,))
        self.assertIsNotNone(out_row)
        self.assertEqual(out_row["text"], "Here is the board.")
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
        # the reads of a message's artifacts (the phone's chat, the state's windows) go by its links, never all of them
        planned(self, lambda: (hub.carried_pages([rid1]), hub.page_links_window(rid1),
                               hub.page_links_between(rid1, rid1 + 1), hub.page_links_for_report(rid1)))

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


class PageReads(PageCase):
    """What each app reads of artifacts on the reports and in its features follows that app's own word (the gate's
    security read, M1 of 3 December 2026): GET /ui/state (and its head and its cursor's deltas), GET /ui/mobile, GET
    /ui/mobile/chat/<agent> and GET /ui/older. One artifact is linked to the oldest report, which is in an older block
    (small blocks here, as test_older_rows.RowsCase has them), and to the newest, which is in the window. Each test runs
    behind the wall (PageCase's setUp patches PAGES_SHIPPED True), unless it shuts the wall itself."""

    def setUp(self):
        for table, size in ((hub.ROWS_KEEP, 3), (hub.ROWS_BLOCK, 4)):    # before the records: the triggers take them
            sized = patch.dict(table, {"reports": size})
            sized.start()
            self.addCleanup(sized.stop)
        self.addCleanup(hub.ROWS.update, on=False)      # the next test's own records say it again
        super().setUp()
        self.pid = self.seed_artifact(keeper="wes", name="q4-board", title="Q4 Revenue")
        self.reports = [hub.ins("INSERT INTO owner_reports(text,about,created,agent,in_reply_to,pushed) "
                                "VALUES(?,?,?,?,?,?)", (f"report {n}", "the board", 1000 + n, "wes", None, 0))
                        for n in range(12)]
        self.linked = {self.reports[0], self.reports[-1]}
        for report in sorted(self.linked):
            hub.ins("INSERT INTO page_links(page,report,created) VALUES(?,?,?)", (self.pid, report, 2000))

    @staticmethod
    def pages_of(reports):
        """{report: its artifacts' ids} of the reports that carry a `pages` field."""
        return {r["id"]: [p["id"] for p in r["pages"]] for r in reports if "pages" in r}

    def seen(self, source=MAC, token=KEY, draws=None):
        """What one app reads: {read: its features hold "pages", or the artifacts of its reports}. draws: the app's
        X-Fleet-Draws on its reads of the state (a device's read without it takes the device's word back)."""
        headers = {"X-Fleet-Draws": draws} if draws is not None else None
        read = {}
        for path in ("/ui/state", "/ui/state?head=1", "/ui/mobile"):
            code, _, body = self.json_call(path, source=source, token=token, headers=headers)
            self.assertEqual(code, 200, (path, body))
            read[path] = "pages" in body["ui_features"]
            if path == "/ui/state":
                read["reports"] = self.pages_of(body["reports"])
        code, _, chat = self.json_call(f"/ui/mobile/chat/wes?db={DB}", source=source, token=token)
        self.assertEqual(code, 200, chat)
        read["chat"] = self.pages_of(i for i in chat["items"] if i["kind"] == "report")
        if source == MAC:                       # a device reads no /ui/older (DEVICE_PATHS)
            code, _, older = self.json_call(f"/ui/older?db={DB}&list=reports&from=0", source=source, token=token)
            self.assertEqual(code, 200, older)
            read["older"] = self.pages_of(older["reports"])
        return read

    def delta(self, write, source=MAC, token=KEY, draws=None):
        """{report: its `pages` field or None} of the reports in one cursor delta of an app around `write`."""
        headers = {"X-Fleet-Draws": draws} if draws is not None else None
        _, _, at = self.json_call("/ui/state", source=source, token=token, headers=headers)
        write()
        code, _, changed = self.json_call(f"/ui/state?since={at['seq']}&db={at['db']}", source=source, token=token,
                                          headers=headers)
        self.assertEqual(code, 200, changed)
        self.assertFalse(changed["reset"])
        return {int(c["key"]): c["value"].get("pages") for c in changed["changes"] if c["kind"] == "reports"}

    def retitle(self, title):
        return lambda: hub.q("UPDATE pages SET title=? WHERE id=?", (title, self.pid))

    def test_each_app_gets_artifacts_on_its_own_word(self):
        """The bug (M1): the features and the reports follow the computer's word alone, so once the Mac says "pages",
        a phone or a PC app whose build never said it gets the feature and the artifacts of every report, from each of
        its reads. Each app gets them on its own word, and a phone that says the word gets them from then on."""
        self.open_pages()
        phone = self.enroll_phone()
        old, new = self.reports[0], self.reports[-1]
        every = {old: [f"PG-{self.pid}"], new: [f"PG-{self.pid}"]}
        mac = self.seen()
        self.assertEqual(mac, {"/ui/state": True, "/ui/state?head=1": True, "/ui/mobile": True, "reports": every,
                               "chat": every, "older": {old: [f"PG-{self.pid}"]}})
        apart = dict(source=test_mobile.PHONE, token=phone, draws="need_pictures")   # its build has no "pages"
        self.assertEqual(self.seen(**apart), {"/ui/state": False, "/ui/state?head=1": False, "/ui/mobile": False,
                                              "reports": {}, "chat": {}})
        self.assertTrue(hub.pages_open())                   # the computer's word stands all the while
        self.assertEqual(self.delta(self.retitle("Q4 Revenue v2"), **apart), {old: None, new: None})
        moved = self.delta(self.retitle("Q4 Revenue v3"))
        self.assertEqual({r: [p["title"] for p in pages] for r, pages in moved.items()},
                         {old: ["Q4 Revenue v3"], new: ["Q4 Revenue v3"]})
        said = dict(apart, draws="need_pictures,pages")     # the phone's build that draws artifacts
        self.assertEqual(self.seen(**said), {"/ui/state": True, "/ui/state?head=1": True, "/ui/mobile": True,
                                             "reports": every, "chat": every})
        self.assertEqual({r: [p["title"] for p in pages] for r, pages in
                          self.delta(self.retitle("Q4 Revenue v4"), **said).items()},
                         {old: ["Q4 Revenue v4"], new: ["Q4 Revenue v4"]})

    def test_no_artifact_on_an_older_block_or_a_delta_while_closed_or_unsaid(self):
        """The bug: GET /ui/older or a cursor's delta gives a report's artifacts while the snapshot gives none: with
        the wall shut (the key and the word "pages" hold, PAGES_SHIPPED is False), or while the computer that reads
        them has not said "pages". A reader that asked no gate, or asked only on the snapshot's path, would show
        them."""
        self.open_pages()
        old, new = self.reports[0], self.reports[-1]
        with patch.object(hub, "PAGES_SHIPPED", False):
            self.assertEqual(self.seen(), {"/ui/state": False, "/ui/state?head=1": False, "/ui/mobile": False,
                                           "reports": {}, "chat": {}, "older": {}})
            self.assertEqual(self.delta(self.retitle("Shut")), {old: None, new: None})
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)     # an app of the computer without it
        self.assertEqual(self.seen(), {"/ui/state": False, "/ui/state?head=1": False, "/ui/mobile": False,
                                       "reports": {}, "chat": {}, "older": {}})
        self.assertEqual(self.delta(self.retitle("Unsaid")), {old: None, new: None})
        self.open_pages()                                   # and the same reads carry them once it says the word
        self.assertEqual(self.seen()["older"], {old: [f"PG-{self.pid}"]})
        self.assertEqual({r: [p["title"] for p in pages] for r, pages in self.delta(self.retitle("Said")).items()},
                         {old: ["Said"], new: ["Said"]})

    def test_a_new_word_of_an_app_is_a_new_snapshot_at_its_next_delta(self):
        """R24: an app's word moves what it reads (its `ui_features`, the artifacts of its reports), and the hub keeps
        the word in app_draws, which the cursor's journal did not watch. The bug: a phone whose new build says "pages"
        for the first time on a read of its cursor gets a delta with no change, and goes on with no artifacts and no
        feature until something else resets its cursor; and a Mac app that takes the word back keeps both. Now each
        change of the word is a new snapshot at the next delta."""
        self.open_pages()
        phone = self.enroll_phone()
        every = {self.reports[0]: [f"PG-{self.pid}"], self.reports[-1]: [f"PG-{self.pid}"]}

        def next_read(source, token, before, after):
            _, _, at = self.json_call("/ui/state", source=source, token=token, headers={"X-Fleet-Draws": before})
            code, _, read = self.json_call(f"/ui/state?since={at['seq']}&db={at['db']}", source=source, token=token,
                                           headers={"X-Fleet-Draws": after})
            self.assertEqual(code, 200, read)
            return read["reset"], "pages" in read.get("ui_features", ()), self.pages_of(read.get("reports", ()))
        self.assertEqual(next_read(test_mobile.PHONE, phone, "need_pictures", "need_pictures,pages"),
                         (True, True, every))
        self.assertEqual(next_read(MAC, KEY, "need_pictures,pages", "need_pictures"), (True, False, {}))

    def test_a_delta_carries_each_change_of_a_report_s_artifact(self):
        """C2/R24: a client that reads the cursor's deltas holds each report with an artifact as a new snapshot gives
        it, after the artifact is renamed, gets a new version and ends. The bug: a field of a report's entry that the
        cursor's watch of pages does not name (the version, which each write_page moves) changes in the snapshot and in
        no delta, so the app shows the old entry until its next reset; or a watch that misses the title or the end."""
        self.open_pages()
        _, _, at = self.json_call("/ui/state")
        held, seq = {r["id"]: r for r in at["reports"]}, at["seq"]
        for why, write in (
                ("renamed", self.retitle("Q4 Revenue v2")),
                ("a new version", lambda: hub.q("UPDATE pages SET current_version=current_version+1, updated=? "
                                                "WHERE id=?", (hub.now(), self.pid))),
                ("ended", lambda: hub.q("UPDATE pages SET ended=? WHERE id=?", (hub.now(), self.pid)))):
            write()
            code, _, changed = self.json_call(f"/ui/state?since={seq}&db={DB}")
            self.assertEqual(code, 200, changed)
            self.assertFalse(changed["reset"], why)
            held.update({int(c["key"]): c["value"] for c in changed["changes"] if c["kind"] == "reports"})
            seq = changed["seq"]
            _, _, whole = self.json_call("/ui/state")
            now = {r["id"]: r for r in whole["reports"]}
            self.assertEqual({r: held[r] for r in self.linked}, {r: now[r] for r in self.linked}, why)
        self.assertEqual([(p["title"], p["ended"] is not None) for p in now[self.reports[0]]["pages"]],
                         [("Q4 Revenue v2", True)])

    def test_the_word_and_the_rows_of_a_read_are_of_one_moment(self):
        """Reader B's point 2 (3 December 2026): each read asked pages_for before its state_moment(). The bug: the
        computer says "pages" for the first time between the two; the answer's `seq` and token are past the reset that
        the word wrote (app_draws' watch), while its features and reports are of before the word, so the next delta from
        that `seq` has no reset and the phone shows no artifacts until another reset, hours or days later. Now the word
        is read in the moment of the rows: a word said as the moment starts is in the answer, and the next delta has
        nothing new."""
        self.keyed(KEY)
        phone = self.enroll_phone()
        said = {"X-Fleet-Draws": "need_pictures,pages"}
        real, fire = hub.state_moment, []

        def word_as_the_moment_starts():
            if fire and sys._getframe(1).f_code.co_name == fire[0]:
                fire.clear()        # the Mac's read, in another thread, says the word for the first time now
                hub.draws_heard(hub.DRAWS_COMPUTER, hashlib.sha256(KEY.encode()).hexdigest(), "need_pictures,pages")
            return real()
        every = {self.reports[0]: [f"PG-{self.pid}"], self.reports[-1]: [f"PG-{self.pid}"]}
        for path, reader in (("/ui/state", "state_snapshot"), ("/ui/state?head=1", "state_head"),
                             ("/ui/mobile", "phone_mobile")):
            self.read(source=MAC, token=KEY, draws="need_pictures", present=True)     # the computer has not said it
            self.assertFalse(hub.pages_open(), path)
            fire.append(reader)
            with patch.object(hub, "state_moment", word_as_the_moment_starts):
                code, _, body = self.json_call(path, source=test_mobile.PHONE, token=phone, headers=said)
            self.assertEqual((code, fire, "pages" in body["ui_features"]), (200, [], True), path)
            if path == "/ui/state":
                self.assertEqual(self.pages_of(body["reports"]), every)
                code, _, next_read = self.json_call(f"/ui/state?since={body['seq']}&db={DB}", source=test_mobile.PHONE,
                                                    token=phone, headers=said)
                self.assertEqual((code, next_read["reset"], next_read["changes"]), (200, False, []))

    def test_the_marks_of_older_report_blocks_follow_what_the_app_gets(self):
        """Reader A's S2 and reader B's 8 (3 December 2026): the Mac keeps each block of the older reports, on its disk
        too, until the block's mark changes. The bug: the marks of the head (GET /ui/older, a window read's
        `older_rows`, a delta's header) and of each block held the block size, the count and the team's digest, and not
        whether the app gets artifacts; so after the wall shut, the word went or the Mac's build said "pages", the kept
        blocks kept the old answer: entries that open to a refusal, or no artifact. Now each mark changes with that
        answer and comes back with it, and a delta's head has the marks of a fresh read."""
        self.open_pages()

        def marks():
            code, _, head = self.json_call(f"/ui/older?db={DB}&list=reports")
            self.assertEqual(code, 200, head)
            _, _, block = self.json_call(f"/ui/older?db={DB}&list=reports&from=0")
            _, _, state = self.json_call("/ui/state?rest=window")
            return (head["mark"], [b["mark"] for b in head["blocks"]], block["mark"],
                    state["older_rows"]["reports"]["mark"])

        def delta_head_is_a_fresh_one():
            _, _, at = self.json_call("/ui/state?rest=window")
            hub.ins("INSERT INTO owner_reports(text,about,created,agent,in_reply_to,pushed) VALUES(?,?,?,?,?,?)",
                    ("one more", "the board", 3000, "wes", None, 0))
            code, _, changed = self.json_call(f"/ui/state?rest=window&since={at['seq']}&db={DB}")
            self.assertEqual((code, changed["reset"]), (200, False), changed)
            head = next(c["value"] for c in changed["changes"] if (c["kind"], c["key"]) == ("header", "older_rows"))
            _, _, fresh = self.json_call("/ui/state?rest=window")
            self.assertEqual(head["reports"]["mark"], fresh["older_rows"]["reports"]["mark"])
        opened = marks()
        with patch.object(hub, "PAGES_SHIPPED", False):
            shut = marks()
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)
        unsaid = marks()
        self.open_pages()
        self.assertEqual(marks(), opened)
        self.assertEqual(shut, unsaid)
        self.assertEqual([a == b for a, b in zip(opened[:1] + opened[2:], shut[:1] + shut[2:])], [False] * 3)
        self.assertTrue(all(a != b for a, b in zip(opened[1], shut[1])) and opened[1])
        delta_head_is_a_fresh_one()

    def test_a_read_that_names_no_app_of_the_owners_gets_no_artifact(self):
        """Reader A's N4: two reads of the phone's own functions name the app that reads them in their own way: the
        snapshot of a cursor read whose view is mobile (Handler.cursor_answer) and the connected apps' reads
        (capp_read), which name no app of the owner's at all. The bug: one of them names the computer, so a phone whose
        build never said "pages", or a connected app, gets the computer's answer: the feature and every artifact."""
        self.open_pages()
        phone = self.enroll_phone()
        unsaid = {"X-Fleet-Draws": "need_pictures"}
        _, _, at = self.json_call("/ui/mobile", source=test_mobile.PHONE, token=phone, headers=unsaid)
        hub.q("INSERT INTO state_changes(entity_kind,entity_key,op,updated_at) VALUES('reset','state','reset',?)",
              (hub.now(),))
        code, _, snapshot = self.json_call(f"/ui/state?since={at['seq']}&db={DB}&view=mobile",
                                           source=test_mobile.PHONE, token=phone, headers=unsaid)
        self.assertEqual((code, snapshot["reset"], "pages" in snapshot["ui_features"]), (200, True, False), snapshot)
        status, fleet_status = hub.capp_read("fleet_status", {})
        self.assertEqual((status, "pages" in fleet_status["ui_features"]), (200, False))
        status, chat = hub.capp_read("read_chat", {"agent": "wes"})
        self.assertEqual((status, self.pages_of(i for i in chat["items"] if i["kind"] == "report")), (200, {}))
        mac = self.seen()                           # the same reads carry them for the app that said the word
        self.assertTrue(mac["/ui/mobile"] and mac["chat"])
