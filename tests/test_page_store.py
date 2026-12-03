"""Agent artifacts stage 1, piece 1 steps A2-A4 (dormant hub groundwork):
- APP_DRAWS['pages'] and pages_open() (closed on a keyless hub, H6, and while any owner app has not advertised pages)
- artifact store tables, ~/.fleet/pages/ isolation from ~/.fleet/attachments/ (H1), version budget + file sweep
- agent rename, agent removal keeper transfer (H9), and person removal clearing shares/rows (Teams D24, D69)
- hub restore (read_bundle) accepts streamed pages/PG-<id>/<file> members (H4 release 1; backup writes none yet)."""
import hashlib
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import hub
from leftovers import scratch_home
from test_need_pictures import DrawsCase, KEY, MAC, PHONE


def setUpModule():
    scratch_home()


def load_tests(loader, _tests, _pattern):
    """Only this file's checks: the harness comes from test_mobile, whose own tests stay in their own file."""
    suite = unittest.TestSuite()
    for cls in (PageGuard, PageStore):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class PageGuard(DrawsCase):
    """Mac-first pages_open(): closed on a keyless hub, with a broken key, or while the owner's computer omits 'pages';
    opens as soon as the computer advertises 'pages' with a valid owner key, even if an enrolled phone does not."""

    def test_pages_open_requires_valid_owner_key_and_computer_draws_mac_first(self):
        self.assertIn("pages", hub.APP_DRAWS)
        self.assertFalse(hub.pages_open())
        # H6: on a keyless hub, computer_draws('pages') is True after computer sends header, yet pages_open() stays False
        self.read(source=MAC, draws="need_pictures,pages", present=True)
        self.assertTrue(hub.computer_draws("pages"))
        self.assertFalse(hub.pages_open())

        # Enrolling a phone (which does NOT advertise 'pages') + registering the computer key
        phone_key = self.enrolled()
        self.keyed(KEY)
        self.assertFalse(hub.pages_open())      # old keyless draw row no longer matches the new key
        self.read(source=PHONE, token=phone_key, draws="need_pictures", path="/ui/mobile")
        self.assertFalse(hub.pages_open())      # computer has not advertised 'pages' with its key yet

        # Mac-first: once the computer sends 'pages' with its key, pages_open() opens even though phone omits 'pages'
        self.read(source=MAC, token=KEY, draws="need_pictures,pages", present=True)
        self.assertFalse(hub.apps_draw("pages"))    # phone still omits 'pages'
        self.assertTrue(hub.pages_open())

        # A broken owner key file closes the guard immediately
        with patch.object(hub, "owner_key", return_value=dict(hub.OWNER_KEY_BROKEN)):
            self.assertFalse(hub.pages_open())

        # Computer dropping 'pages' closes the guard again
        self.read(source=MAC, token=KEY, draws="need_pictures", present=True)
        self.assertFalse(hub.pages_open())


class PageStore(DrawsCase):
    """Artifact file store, sweep isolation, rename/remove/person_remove hooks, and backup restore acceptance."""

    def setUp(self):
        super().setUp()
        self.pages_dir = Path(self.tmp.name) / "pages"
        self.attach_dir = Path(self.tmp.name) / "attachments"
        hub.CFG["page_dir"] = str(self.pages_dir)
        hub.CFG["attachment_dir"] = str(self.attach_dir)
        self.addCleanup(lambda: (hub.CFG.pop("page_dir", None), hub.CFG.pop("attachment_dir", None)))

    def test_store_dedupe_and_sweep_isolation_from_attachments(self):
        html = b"<h1>Live</h1>"
        sha = hub.page_write(html)
        self.assertEqual(hub.page_write(html), sha)
        self.assertEqual(hub.page_bytes(sha, len(html)), html)
        self.assertIsNone(hub.page_bytes(sha, len(html) + 1))

        # Put an attachment in attach_dir and verify neither sweep touches the other folder
        att_sha = hub.attachment_write(b"hello", "text/plain")
        old_sha = hub.page_write(b"stale-version")
        orphan_sha = hub.page_write(b"orphan-bytes")
        with hub.transaction():
            pid = hub.DB.execute(
                "INSERT INTO pages(keeper,name,title,created,updated,current_version) VALUES('wes','board','Board',1,2,2)"
            ).lastrowid
            v1 = hub.DB.execute(
                "INSERT INTO page_versions(page,version,total_bytes,own_bytes,own_files,created) VALUES(?,1,100,100,1,1)",
                (pid,),
            ).lastrowid
            v2 = hub.DB.execute(
                "INSERT INTO page_versions(page,version,total_bytes,own_bytes,own_files,created) VALUES(?,2,100,100,1,2)",
                (pid,),
            ).lastrowid
            hub.DB.execute("INSERT INTO page_files(version_id,path,sha256,size) VALUES(?,'index.html',?,?)",
                           (v1, old_sha, len(b"stale-version")))
            hub.DB.execute("INSERT INTO page_files(version_id,path,sha256,size) VALUES(?,'index.html',?,?)",
                           (v2, sha, len(html)))

        # Make all files look older than 1 hour so sweeps consider them
        t_old = 100.0
        for p in (*self.pages_dir.iterdir(), *self.attach_dir.iterdir()):
            os.utime(p, (t_old, t_old))

        with patch.object(hub, "PAGE_VERSION_KEEP_BYTES", 150):
            hub.page_sweep(t_old + hub.ATTACH_WAIT + 60)

        # Current version survives; old version over budget and orphan go; attachment file untouched
        self.assertEqual(hub.page_bytes(sha, len(html)), html)
        self.assertIsNone(hub.page_bytes(old_sha, len(b"stale-version")))
        self.assertIsNone(hub.page_bytes(orphan_sha, len(b"orphan-bytes")))
        self.assertTrue((self.attach_dir / hub.attachment_disk_name(att_sha, "text/plain")).exists())

        # attachment_sweep does not touch page_dir
        hub.attachment_sweep(t_old + hub.ATTACH_WAIT + 120)
        self.assertEqual(hub.page_bytes(sha, len(html)), html)

    def test_agent_rename_remove_and_person_remove(self):
        """A person's removal blanks their rows and shares; an agent's removal moves its artifacts to the agent above
        it (a free name on a clash), ends its shares and the links of its reports, and keeps another agent's links."""
        with hub.transaction():
            p1 = hub.DB.execute(
                "INSERT INTO pages(keeper,name,title,created,updated,current_version) VALUES('wes','board','W',1,1,1)"
            ).lastrowid
            p2 = hub.DB.execute(
                "INSERT INTO pages(keeper,name,title,created,updated,current_version) VALUES('lena','board','L',1,1,1)"
            ).lastrowid
            hub.DB.execute("INSERT INTO page_shares(page,agent,level,created) VALUES(?,'wes','open',1)", (p2,))
            pid = hub.DB.execute("INSERT INTO people(name,role,added) VALUES('Pat','customer',1)").lastrowid
            hub.DB.execute("INSERT INTO page_shares(page,person,level,created) VALUES(?,?,'write',1)", (p1, pid))
            hub.DB.execute("INSERT INTO page_versions(page,version,total_bytes,own_bytes,own_files,made_by,created) "
                           "VALUES(?,1,10,10,1,?,1)", (p1, pid))
            hub.DB.execute("INSERT INTO page_rows(page,list,key,value,by,hand,made_by,updated,revision) "
                           "VALUES(?,'notes','k1','secret','P-'||?,'app',?,1,1)", (p1, pid, pid))
            hub.DB.execute("INSERT INTO page_record(page,list,key,op,value,by,hand,made_by,at,revision) "
                           "VALUES(?,'notes','k1','set','secret','P-'||?,'app',?,1,1)", (p1, pid, pid))

        # Removing person clears shares and blanks rows/record/made_by
        hub.person_remove(pid, 10.0)
        self.assertEqual(hub.q("SELECT * FROM page_shares WHERE person=?", (pid,)), [])
        row = hub.q1("SELECT value, by, made_by FROM page_rows WHERE page=?", (p1,))
        self.assertEqual((row["value"], row["by"], row["made_by"]), ("", f"P-{hub.NO_PERSON}", hub.NO_PERSON))
        rec = hub.q1("SELECT value, by, made_by FROM page_record WHERE page=?", (p1,))
        self.assertEqual((rec["value"], rec["by"], rec["made_by"]), ("", f"P-{hub.NO_PERSON}", hub.NO_PERSON))
        ver = hub.q1("SELECT made_by FROM page_versions WHERE page=?", (p1,))
        self.assertEqual(ver["made_by"], hub.NO_PERSON)

        # Removing agent 'wes' (reports_to 'lena') moves p1 to 'lena' and deletes wes's share. Lena keeps p1's name and
        # its -<id> form already, so the move finds a free name and the UNIQUE index of a keeper's names does not fail
        # the whole removal (security read 1, S5); lena's own share of p1 goes, as lena keeps it now.
        self.team(wes="lena", lena=None)
        self.page("lena", f"board-{p1}")
        with hub.transaction():
            hub.DB.execute("INSERT INTO page_shares(page,agent,level,created) VALUES(?,'lena','open',1)", (p1,))
            report = hub.DB.execute("INSERT INTO owner_reports(text,about,created,agent) VALUES('Done','',1,'wes')"
                                    ).lastrowid
            hub.DB.execute("INSERT INTO page_links(page,report,created) VALUES(?,?,1)", (p1, report))
            other = hub.DB.execute("INSERT INTO owner_reports(text,about,created,agent) VALUES('Mine','',1,'lena')"
                                   ).lastrowid
            hub.DB.execute("INSERT INTO page_links(page,report,created) VALUES(?,?,1)", (p2, other))
            hub.remove_rows("wes", 20.0, above="lena")
        moved = hub.q1("SELECT keeper, name FROM pages WHERE id=?", (p1,))
        self.assertEqual((moved["keeper"], moved["name"]), ("lena", f"board-{p1}-2"))
        self.assertEqual(hub.q("SELECT * FROM page_shares WHERE agent='wes'"), [])
        self.assertEqual(hub.q("SELECT * FROM page_shares WHERE page=? AND agent IS NOT NULL", (p1,)), [])
        # its reports go, and their ids are free for the next report: the artifact's link to one goes with it
        # (the Vault area's read), or the artifact would stand under the next report that takes the id
        self.assertEqual(hub.q("SELECT * FROM page_links WHERE report=?", (report,)), [])
        self.assertEqual([r["page"] for r in hub.q("SELECT page FROM page_links WHERE report=?", (other,))], [p2])

    def team(self, **lines):
        """Agents of the test's team, each with the agent that it reports to (None: the manager's line)."""
        for name, up in lines.items():
            hub.TEAM["agents"][name] = dict({"role": "worker", "runtime": "claude"},
                                            **({"reports_to": up} if up else {}))
            self.addCleanup(hub.TEAM["agents"].pop, name, None)

    def page(self, keeper, name):
        with hub.transaction():
            return hub.DB.execute("INSERT INTO pages(keeper,name,title,created,updated,current_version) "
                                  "VALUES(?,?,'T',1,1,1)", (keeper, name)).lastrowid

    def test_a_removed_agents_artifacts_never_stay_under_a_name_that_is_gone(self):
        """Security read 1, S5: a reporting line that names an agent that is gone gives the artifacts to the manager,
        and with no agent to receive them they end under a name that no agent can have. Else a new agent that takes
        the freed name (free_name) would keep them: read the owner's rows, and name, share and end them."""
        self.team(wes="gone")
        first = self.page("wes", "board")
        with hub.transaction():
            hub.remove_rows("wes", 20.0, above="gone")
        self.assertEqual(hub.q1("SELECT keeper FROM pages WHERE id=?", (first,))["keeper"], hub.manager_name())
        second = self.page("wes", "plan")
        with patch.object(hub, "manager_name", return_value="nobody"), hub.transaction():
            hub.remove_rows("wes", 30.0, above="gone")
        row = hub.q1("SELECT keeper, ended FROM pages WHERE id=?", (second,))
        self.assertEqual((row["keeper"], row["ended"]), (hub.spent_name("wes", 30.0), 30.0))
        self.assertIsNone(hub.AGENT_NAME.fullmatch(row["keeper"]))

    def test_restore_accepts_streamed_page_members_and_refuses_bad_ones(self):
        # Make a real backup first and confirm it writes no pages/ member yet (H4 release 1)
        bundle_dir = Path(self.tmp.name) / "bundle"
        bundle_dir.mkdir()
        zip_path, manifest = hub.backup_bundle(str(bundle_dir))
        self.assertFalse(any(k.startswith("pages/") for k in manifest["files"]))

        # Add a valid pages/PG-1/index.html member and check read_bundle streams it into page_dir
        body = b"<!doctype html><p>ok</p>"
        sha = hashlib.sha256(body).hexdigest()
        with_page = Path(self.tmp.name) / "with-page.zip"
        manifest["files"]["pages/PG-1/index.html"] = {"bytes": len(body), "sha256": sha}
        with zipfile.ZipFile(zip_path, "r") as src, zipfile.ZipFile(with_page, "w", zipfile.ZIP_DEFLATED) as dst:
            for item in src.infolist():
                if item.filename == hub.BACKUP_MANIFEST:
                    dst.writestr(item, hub.manifest_bytes(manifest))
                else:
                    dst.writestr(item, src.read(item.filename))
            dst.writestr("pages/PG-1/index.html", body)

        records_out = str(Path(self.tmp.name) / "unpacked.sqlite3")
        hub.read_bundle(str(with_page), records_out)
        self.assertEqual(hub.page_bytes(sha, len(body)), body)

        # Bad path (disallowed extension .py) must be refused
        bad_zip = Path(self.tmp.name) / "bad-page.zip"
        bad_manifest = json.loads(json.dumps(manifest))
        bad_manifest["files"]["pages/PG-1/evil.py"] = {"bytes": len(body), "sha256": sha}
        with zipfile.ZipFile(with_page, "r") as src, zipfile.ZipFile(bad_zip, "w", zipfile.ZIP_DEFLATED) as dst:
            for item in src.infolist():
                if item.filename == hub.BACKUP_MANIFEST:
                    dst.writestr(item, hub.manifest_bytes(bad_manifest))
                else:
                    dst.writestr(item, src.read(item.filename))
            dst.writestr("pages/PG-1/evil.py", body)

        with self.assertRaises(hub.Refusal):
            hub.read_bundle(str(bad_zip), str(Path(self.tmp.name) / "unpacked-bad.sqlite3"))


if __name__ == "__main__":
    unittest.main()
