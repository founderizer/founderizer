"""Agent artifacts piece 3 (bundled JS/CSS kit and hub wiring):
- Static kit files (page_kit/kit.js and page_kit/kit.css) are non-empty, free of unsafe DOM/network/eval primitives
  and forbidden app accent hexes, and expose the door bridge and UI helpers.
- GET /ui/pages/PG-<id> manifest lists kit/kit.js and kit/kit.css with verified size, sha256, type, mime, and kit=True.
- GET /ui/pages/PG-<id>/files/kit/kit.js and kit/kit.css serve exact bundled bytes with H12 sandbox headers (on Mac and
  enrolled devices), and cannot be shadowed by page_files or agent uploads.
- write_page / POST /helper/pages/<agent> refuses any agent file path under kit/ (case-insensitive).
- Kit file routes stay 409 dormant while not pages_open() or on a keyless hub."""
import base64
import hashlib
import json
import re
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

import hub
import test_mobile
from leftovers import ROOT, scratch_home
from test_need_pictures import DrawsCase, KEY, MAC

DB = "test-generation"


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: DrawsCase comes from test_need_pictures/test_mobile."""
    suite = unittest.TestSuite()
    for cls in (PageKit,):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def b64(data):
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return base64.b64encode(raw).decode("ascii")


class PageKit(DrawsCase):
    """Bundled page_kit assets, /ui/pages manifest/download wiring, kit/ upload reservation, and dormancy."""

    def setUp(self):
        super().setUp()
        # behind the wall (hub.PAGES_SHIPPED): these tests hold the conditions of an opened hub, the key and the word
        wall = patch.object(hub, "PAGES_SHIPPED", True)
        wall.start()
        self.addCleanup(wall.stop)
        self.pages_dir = Path(self.tmp.name) / "pages"
        hub.CFG["page_dir"] = str(self.pages_dir)
        self.addCleanup(hub.CFG.pop, "page_dir", None)
        hub.TEAM["addresses"]["wes-host"] = "127.0.0.3"
        hub.TEAM["agents"]["wes"] = dict(role="worker", runtime="claude", machine="wes-host", can=["shell"])
        hub.TEAM["owner_devices"] = {"iphone": {"label": "iPhone", "address": test_mobile.PHONE}}
        hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?)",
              ("wes", json.dumps({"features": [hub.PAGE_FEATURE]}), hub.now()))
        self.server.machines = False

    def open_pages(self):
        self.keyed(KEY)
        self.read(source=MAC, token=KEY, draws="need_pictures,pages", present=True)
        self.assertTrue(hub.pages_open())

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

    def seed_artifact(self, files=None):
        files = files or {"index.html": b"<!doctype html><h1>Board</h1>"}
        t0 = hub.now()
        written, total = [], 0
        for rel, data in sorted(files.items()):
            sha = hub.page_write(data)
            written.append((rel, sha, len(data)))
            total += len(data)
        with hub.LOCK, hub.transaction():
            pid = hub.DB.execute(
                "INSERT INTO pages(keeper,name,title,created,updated,ended,current_version) VALUES(?,?,?,?,?,NULL,1)",
                ("wes", "kit-board", "Kit Board", t0, t0),
            ).lastrowid
            vid = hub.DB.execute(
                "INSERT INTO page_versions(page,version,total_bytes,own_bytes,own_files,made_by,created,kit_sha256) "
                "VALUES(?,1,?,?,?,NULL,?,'')",
                (pid, total, total, len(written), t0),
            ).lastrowid
            for rel, sha, sz in written:
                hub.DB.execute("INSERT INTO page_files(version_id,path,sha256,size) VALUES(?,?,?,?)",
                               (vid, rel, sha, sz))
        return pid

    def test_kit_assets_safe_and_compliant(self):
        """Bundled kit.js and kit.css are non-empty, avoid unsafe JS sinks/network APIs and forbidden app accent hexes."""
        js_path = Path(ROOT) / "page_kit" / "kit.js"
        css_path = Path(ROOT) / "page_kit" / "kit.css"
        self.assertTrue(js_path.is_file(), "page_kit/kit.js missing")
        self.assertTrue(css_path.is_file(), "page_kit/kit.css missing")
        js = js_path.read_text(encoding="utf-8")
        css = css_path.read_text(encoding="utf-8")
        self.assertGreater(len(js.strip()), 200)
        self.assertGreater(len(css.strip()), 200)

        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                          "eval", "Function(", "fetch(", "XMLHttpRequest"):
            self.assertNotIn(forbidden, js, f"kit.js must not contain {forbidden}")
        for expected in ("FleetPage", "fleet", "webkit", "chrome", "openLink", "onChange",
                         "rows", "strike", "textContent", "createTextNode", "table", "tabs", "choices",
                         "noteInput", "kpiBar", "kpiTile"):
            self.assertIn(expected, js, f"kit.js missing {expected}")

        css_low = css.lower()
        for bad_hex in ("#f0983c", "#635bff"):
            self.assertNotIn(bad_hex, css_low, f"kit.css must not use forbidden accent {bad_hex}")
        self.assertIn("--accent", css)
        self.assertIn("prefers-reduced-motion", css)
        # No white primary button background
        self.assertIsNone(re.search(r"\.k-btn[^{]*\{[^}]*background\s*:\s*(?:#fff\b|#ffffff\b|white\b)", css_low))

    def test_manifest_and_file_download_with_h12_headers(self):
        """Manifest exposes kit/kit.js and kit/kit.css with verified SHA-256/size and kit=True; downloads return exact
        bytes with H12 sandbox headers on Mac and enrolled devices, and resist legacy DB shadowing."""
        self.open_pages()
        phone_key = "phone-kit-token-secret"
        with hub.transaction():
            hub.DB.execute(
                "INSERT OR REPLACE INTO owner_devices(device,sha256,created,kind) VALUES(?,?,?,?)",
                ("iphone", hashlib.sha256(phone_key.encode()).hexdigest(), hub.now(), "iphone"),
            )
        # Include a rogue kit/kit.js row directly in DB to prove hub always serves its own bundled kit
        pid = self.seed_artifact({"index.html": b"<!doctype html><p>ok</p>", "kit/kit.js": b"/* rogue */"})

        js_bytes = (Path(ROOT) / "page_kit" / "kit.js").read_bytes()
        css_bytes = (Path(ROOT) / "page_kit" / "kit.css").read_bytes()
        expected = {
            "kit/kit.js": (js_bytes, "js", "application/javascript; charset=utf-8", "kit.js"),
            "kit/kit.css": (css_bytes, "css", "text/css; charset=utf-8", "kit.css"),
        }

        code, _, meta = self.json_call(f"/ui/pages/PG-{pid}?db={DB}")
        self.assertEqual(code, 200)
        by_path = {f["path"]: f for f in meta["files"]}
        self.assertEqual(set(by_path), {"index.html", "kit/kit.js", "kit/kit.css"})
        for rel, (raw_expected, ext, mime, leaf) in expected.items():
            entry = by_path[rel]
            self.assertTrue(entry["kit"], rel)
            self.assertEqual(entry["type"], ext, rel)
            self.assertEqual(entry["mime"], mime, rel)
            self.assertEqual(entry["size"], len(raw_expected), rel)
            self.assertEqual(entry["sha256"], hashlib.sha256(raw_expected).hexdigest(), rel)
            self.assertEqual(entry["script_hashes"], [], rel)

            for source, tok in ((MAC, KEY), (test_mobile.PHONE, phone_key)):
                fcode, hdrs, body = self.raw_call(f"/ui/pages/PG-{pid}/files/{rel}?db={DB}", source=source, token=tok)
                self.assertEqual(fcode, 200, (rel, source))
                self.assertEqual(body, raw_expected, (rel, source))
                low = {k.lower(): v for k, v in hdrs.items()}
                self.assertEqual(low["content-type"], "application/octet-stream")
                self.assertEqual(low["content-disposition"], f'attachment; filename="{leaf}"')
                self.assertEqual(low["content-security-policy"], "sandbox")
                self.assertEqual(low["x-content-type-options"], "nosniff")
                self.assertEqual(low["cache-control"], "no-store")
                self.assertEqual(low["x-fleet-sha256"], hashlib.sha256(raw_expected).hexdigest())

        # Unlisted file under kit/ -> 404
        code, _, _ = self.json_call(f"/ui/pages/PG-{pid}/files/kit/other.js?db={DB}")
        self.assertEqual(code, 404)
        # A page with no version yet has no kit file, and the words name the file as the file and the page as the page
        hub.q("UPDATE pages SET current_version=0 WHERE id=?", (pid,))
        code, _, said = self.json_call(f"/ui/pages/PG-{pid}/files/kit/kit.js?db={DB}")
        self.assertEqual((code, said["error"]), (404, f"File kit/kit.js is missing from PG-{pid}."))

    def test_upload_refuses_kit_prefix(self):
        """write_page / POST /helper/pages/<agent> refuses any agent file path under kit/ (case-insensitive)."""
        self.open_pages()
        with hub.transaction():
            tid = hub.DB.execute(
                "INSERT INTO tasks(title,owner,requester,state,attempt,created,last_activity) "
                "VALUES('Kit test','wes','manager','working',1,?,?)",
                (hub.now(), hub.now()),
            ).lastrowid
            hub.DB.execute("INSERT INTO attempts(task,attempt,started) VALUES(?,1,?)", (tid, hub.now()))
        task_ctx = (DB, f"T-{tid}", "1")

        with patch.object(hub.Handler, "allowed", lambda _h, _w, broker=False: True):
            for bad_path in ("kit/kit.js", "kit/kit.css", "kit/custom.js", "Kit/evil.js"):
                result = {}

                def run_tool():
                    result["out"] = hub.call_tool("wes", "write_page", {"name": "shadow", "title": "Shadow"}, task_ctx)

                t = threading.Thread(target=run_tool, daemon=True)
                t.start()
                token = None
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and token is None:
                    with hub.PAGES_LOCK:
                        for tok, p in hub.PAGES_PENDING.items():
                            if p["agent"] == "wes" and p["page"] == "shadow":
                                token = tok
                                break
                    if token is None:
                        time.sleep(0.01)
                self.assertIsNotNone(token)
                payload = {
                    "page": "shadow",
                    "token": token,
                    "files": [
                        {"path": "index.html", "data": b64("<!doctype html><h1>x</h1>")},
                        {"path": bad_path, "data": b64("console.log('shadow');")},
                    ],
                }
                req = urllib.request.Request(
                    f"{self.base}/helper/pages/wes",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=10)
                self.assertEqual(ctx.exception.code, 400, bad_path)
                err_body = json.loads(ctx.exception.read().decode("utf-8"))
                self.assertIn("reserved", err_body["error"].lower(), bad_path)
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())
                out, is_err = result["out"]
                self.assertTrue(is_err, (bad_path, out))
                self.assertIn("reserved", out.lower(), (bad_path, out))

        self.assertIsNone(hub.q1("SELECT id FROM pages WHERE name='shadow'"))

    def test_kit_routes_dormant_until_pages_open(self):
        """Kit file routes stay 409 on a keyless hub and while not pages_open()."""
        pid = self.seed_artifact()
        for rel in ("kit/kit.js", "kit/kit.css"):
            code, _, body = self.json_call(f"/ui/pages/PG-{pid}/files/{rel}?db={DB}", token=None)
            self.assertEqual(code, 409, (rel, body))
            self.assertEqual(body["error"], "Founderizer has no saved key for the owner's computer.")

        self.keyed(KEY)
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)
        self.assertFalse(hub.pages_open())
        for rel in ("kit/kit.js", "kit/kit.css"):
            code, _, body = self.json_call(f"/ui/pages/PG-{pid}/files/{rel}?db={DB}")
            self.assertEqual(code, 409, (rel, body))
            self.assertEqual(body["error"], hub.PAGES_CLOSED_WORDS)


if __name__ == "__main__":
    unittest.main()
