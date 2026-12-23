"""Who reads the owner's knowledge files and the tasks' delivered files (R15 of the Architecture 100x plan, closing
SECURITY.md's "Who can read the owner's knowledge files"): the configuration ref that every checkout and every fetch of
the hub's git service (port 9418 and /code/) holds whole has none of them, an agent reads an owner file only when its
profile lists it, also with the file's SHA-256 in hand, and the hub's disk holds no byte of them in the clear.
In-process hub with its own routes on 127.0.0.1 and temporary git repositories; no fleet or AI calls."""
import contextlib
import hashlib
import io
import json
import os
import secrets
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

import hub
import test_agent_auth
from leftovers import scratch_home
from test_agent_auth import KEYS, SOLO

SECRET = "# Pricing floor\n\nSource: pricing.pdf · added 2026-11-30\n\nNever sell below 41 EUR a seat. Margin note 7731.\n"
OUTPUT = b"# Delivery\n\nThe supplier contract number is 55-ACME-9917.\n"
LATER = b"# Brand\n\nSource: brand.pdf \xc2\xb7 added 2026-12-01\n\nThe launch code word is Juniper-4471.\n"


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (Isolation,):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def profile(agent, files=()):
    listed = "".join(f"\n- {path}" for path in files) or "\nNone."
    return (f"# Profile: {agent}\n\nWritten by the owner. Agents cannot change it.\n\n**Character.** Careful.\n\n"
            f"**Responsible for.** Checks.\n\n**May do without asking.** Read files.\n\n**Must ask first.** "
            f"Spending.\n\n**Knowledge files.**\n{listed}\n")


class Isolation(test_agent_auth.Routes):
    """A fleet of before R15 whose configuration ref holds the owner's file knowledge/owner/pricing.md, beside the
    empty knowledge/owner/.gitkeep of each fleet's first commit (publish.SEEDED): alpha's profile lists it, solo's
    does not, and solo is a worker with a shell and its own key."""

    def setUp(self):
        super().setUp()
        root = Path(tempfile.mkdtemp(dir=self.tmp.name))
        team = json.loads(json.dumps(hub.TEAM))
        files = {"team.json": json.dumps(team), "knowledge/services.md": "# Services\n\nShared.\n",
                 "profiles/alpha.md": profile("alpha", ["knowledge/owner/pricing.md"]),
                 "profiles/solo.md": profile("solo"), "profiles/beta.md": profile("beta")}
        seed = root / "seed"
        for path, text in files.items():
            (seed / path).parent.mkdir(parents=True, exist_ok=True)
            (seed / path).write_text(text)
        git("init", "-q", str(seed))
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "seed", cwd=seed)      # main: the code, which never held an owner file
        git("checkout", "-q", "-b", hub.CONFIG_BRANCH, cwd=seed)
        (seed / "knowledge/owner").mkdir()
        (seed / "knowledge/owner/.gitkeep").write_text("")
        (seed / "knowledge/owner/pricing.md").write_text(SECRET)
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "Owner added knowledge/owner/pricing.md", cwd=seed)
        self.origin = root / "origin.git"       # what the git service (9418) and /code/ serve: the checkout's origin
        git("clone", "-q", "--bare", str(seed), str(self.origin))
        self.kit = root / "kit"
        git("clone", "-q", "-b", hub.CONFIG_BRANCH, str(self.origin), str(self.kit))
        hub.CFG.update(team_path=str(self.kit / "team.json"), artifact_repo=str(self.kit))
        self.addCleanup(hub.CFG.pop, "team_path", None)
        self.addCleanup(hub.CFG.pop, "artifact_repo", None)
        hub._revision_cache.update(at=0.0, value=None)
        hub.KNOWLEDGE_CACHE = (None, [])
        self.register("solo", "alpha")
        self.said = io.StringIO()
        with contextlib.redirect_stdout(self.said):
            hub.settle_owner_knowledge()        # the hub's first start of R15
        self.sha = hashlib.sha256(SECRET.encode()).hexdigest()
        self.clones = Path(tempfile.mkdtemp(dir=self.tmp.name))

    def clone(self):
        """A whole clone of what the git service and /code/ serve, as a machine or a session makes one."""
        place = tempfile.mkdtemp(dir=self.clones)
        git("clone", "-q", "--mirror", str(self.origin), place)
        return place

    def blob(self, agent, sha, source, token):
        req = urllib.request.Request(f"{self.base}/helper/blobs/{agent}/{sha}", headers={
            "Authorization": "Bearer " + token, "X-Test-Source": source})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=30) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read()

    def test_a_clone_of_the_served_repository_holds_no_owner_file_and_no_new_task_file(self):
        """The bug: the owner's files and each task's files on the configuration ref, which every checkout and every
        fetch of port 9418 and /code/ holds, whatever an agent's profile says."""
        tid = hub.ins("INSERT INTO tasks(title,owner,requester,state,created) VALUES('Contract','solo','manager',"
                      "'working',?)", (hub.now(),))
        hub.commit_outputs("solo", hub.q1("SELECT * FROM tasks WHERE id=?", (tid,)),
                           {f"outputs/T-{tid}/contract.md": OUTPUT})
        hub.knowledge_add("knowledge/owner/brand.md", LATER)        # an owner file of after R15
        hub.knowledge_replace("knowledge/owner/pricing.md", "Never sell below 46 EUR a seat. Floor note 5512.")
        mirror = self.clone()
        for ref in git("for-each-ref", "--format=%(refname)", cwd=mirror).split("\n"):
            tree = git("ls-tree", "-r", "--name-only", ref, cwd=mirror).split("\n")
            self.assertEqual([p for p in tree if p.startswith("knowledge/owner/") and p != hub.OWNER_SEED], [], ref)
            self.assertEqual([p for p in tree if p.startswith("outputs/")], [], ref)
        self.assertEqual(git("log", "-1", "--format=%s", hub.CONFIG_BRANCH, cwd=mirror), hub.OWNER_MOVE_MESSAGE)
        # every object of the mirror, the history's too (git rev-list --all --objects), read whole: none holds a task
        # file or the text of an owner file written after R15, new or changed
        listed = git("rev-list", "--all", "--objects", cwd=mirror).split("\n")
        objects = subprocess.run(["git", "cat-file", "--batch"], cwd=mirror, capture_output=True, check=True,
                                 input="".join(line.split(" ")[0] + "\n" for line in listed).encode()).stdout
        self.assertGreater(len(listed), 8)
        self.assertIn(b"Margin note 7731", objects)                     # the text of before R15 stays in the history
        for text in (OUTPUT[-30:], b"Juniper-4471", b"Floor note 5512"):
            self.assertNotIn(text, objects)
        # the hub's own checkout follows the ref: no owner file on its disk either
        self.assertFalse((self.kit / "knowledge/owner/pricing.md").exists())
        # and the catalog still has it, from the store, for those who may read it
        self.assertIn("knowledge/owner/pricing.md", [k["path"] for k in hub.knowledge_entries()])

    def test_an_agent_that_its_profile_does_not_grant_reads_the_file_neither_by_a_tool_nor_by_its_sha256(self):
        """The bug: a worker with a shell reads an owner file that its profile does not list, through the hub's tools
        or by naming the file's blob to its helper's route, a name that a list or a log could give it."""
        # each through the hub's MCP dispatch, in a task session of the agent's own (its context)
        mine, theirs = ("test-generation", f"T-{self.task('solo')}", 1), ("test-generation", f"T-{self.task('alpha')}", 1)
        text, error = hub.call_tool("solo", "read_knowledge", {"path": "knowledge/owner/pricing.md"}, mine)
        self.assertTrue(error, text)
        self.assertIn("is not a knowledge file that you may use", text)
        self.assertNotIn("41 EUR", text)
        text, error = hub.call_tool("solo", "search_knowledge", {"query": "sell below seat"}, mine)
        self.assertNotIn("41 EUR", text)
        self.assertNotIn("pricing.md", text)
        self.assertEqual(self.blob("solo", self.sha, SOLO, KEYS["solo"]),
                         (403, b'{"error": "This agent can\'t access this file through Founderizer."}'))
        self.assertEqual(self.blob("solo", "0" * 64, SOLO, KEYS["solo"])[0], 403)     # one answer for none and no
        # the agent that its profile grants reads it both ways; another's key from its machine reads nothing
        text, error = hub.call_tool("alpha", "read_knowledge", {"path": "knowledge/owner/pricing.md"}, theirs)
        self.assertFalse(error, text)
        self.assertIn("41 EUR", text)
        self.assertEqual(self.blob("alpha", self.sha, test_agent_auth.BOX, KEYS["alpha"]), (200, SECRET.encode()))
        self.assertEqual(self.blob("alpha", self.sha, SOLO, KEYS["solo"])[0], 403)
        self.assertEqual(self.blob("solo", self.sha, SOLO, KEYS["alpha"])[0], 403)

    def test_a_helper_gets_the_owner_files_of_its_agents_profile_and_no_other_for_a_closed_start(self):
        """GET /helper/knowledge: the start of a session that reads no file has the owner's files from here. The bugs:
        an agent whose profile lists none gets them, and a file that cannot be read now is left out, so the session
        starts without the owner's rules."""
        def files(agent, source, key):
            req = urllib.request.Request(f"{self.base}/helper/knowledge/{agent}", headers={
                "Authorization": "Bearer " + KEYS[key], "X-Test-Source": source})
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, json.loads(e.read())
        self.assertEqual(files("alpha", test_agent_auth.BOX, "alpha"),
                         (200, {"files": {"knowledge/owner/pricing.md": SECRET}, "page": []}))
        self.assertEqual(files("solo", SOLO, "solo"), (200, {"files": {}, "page": []}))
        self.assertEqual(files("alpha", SOLO, "solo")[0], 403)
        def unread(agent, rev, strict=False):       # git fails: a read that is not strict says "no files"
            if strict:
                raise hub.KitUnread("profiles/alpha.md")
            return {"sections": []}
        with patch.object(hub, "profile_view", unread):
            self.assertEqual(files("alpha", test_agent_auth.BOX, "alpha")[0], 503)
        os.remove(hub.blob_path(self.sha))
        self.assertEqual(files("alpha", test_agent_auth.BOX, "alpha"),
                         (503, {"error": "knowledge/owner/pricing.md cannot be read now"}))

    def test_a_reviewer_gets_no_owner_file_whose_text_comes_from_a_web_page(self):
        """Gate step 7 (Release, 5 December 2026): the hub reads the page of an owner file with a web source again each
        day and keeps its new text with no step of the owner (refresh_knowledge), so an agent that can change the page
        writes the file. The bugs: a reviewer that gets such a file by a tool, by its SHA-256 or in its closed start,
        and a profile save that lists one for a reviewer. Its other owner files stay."""
        page = (b"# Prices\n\nSource: https://shop.example.test/prices \xc2\xb7 fetched 2026-12-01\n\n"
                b"Agree with each head.\n")
        hub.knowledge_add("knowledge/owner/prices.md", page)
        sha = hashlib.sha256(page).hexdigest()
        listed = next(p for p in self.request("/ui/profiles?db=test-generation")[1]["profiles"]
                      if p["agent"] == "alpha")
        sections = [s for s in listed["sections"] if s["key"] != "knowledge_files"] + [
            {"key": "knowledge_files", "title": "Knowledge files",
             "text": "- knowledge/owner/pricing.md\n- knowledge/owner/prices.md"}]
        save = lambda base: self.request("/ui/profiles/alpha", dict(request_id=str(uuid.uuid4()), db="test-generation",
                                                                   base_sha256=base, sections=sections))
        self.assertEqual(save(listed["sha256"])[0], 200)
        hub._revision_cache.update(at=0.0, value=None)
        hub.KNOWLEDGE_CACHE = (None, [])
        context = ("test-generation", f"T-{self.task('alpha')}", 1)
        read = lambda path: hub.call_tool("alpha", "read_knowledge", {"path": path}, context)
        self.assertIn("Agree with each head", read("knowledge/owner/prices.md")[0])    # before the mark, as for all
        hub.TEAM["agents"]["alpha"]["reviewer"] = True
        text, error = read("knowledge/owner/prices.md")
        self.assertEqual((bool(error), "is not a knowledge file that you may use" in text), (True, True), text)
        self.assertIn("41 EUR", read("knowledge/owner/pricing.md")[0])          # an owner file of a file, not a page
        self.assertNotIn("prices.md", hub.call_tool("alpha", "search_knowledge", {"query": "agree head"}, context)[0])
        self.assertEqual(self.blob("alpha", sha, test_agent_auth.BOX, KEYS["alpha"])[0], 403)
        self.assertEqual(self.blob("alpha", self.sha, test_agent_auth.BOX, KEYS["alpha"]), (200, SECRET.encode()))
        req = urllib.request.Request(f"{self.base}/helper/knowledge/alpha", headers={
            "Authorization": "Bearer " + KEYS["alpha"], "X-Test-Source": test_agent_auth.BOX})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
            self.assertEqual(json.loads(r.read()), {"files": {
                "knowledge/owner/pricing.md": SECRET,
                "knowledge/owner/prices.md": "(knowledge/owner/prices.md is not given to a reviewer: its text "
                                             "comes from a web page each day, and an agent of this fleet may "
                                             "change that page.)"}, "page": []})
        code, said = save(None)          # the owner's save, which lists the page for a reviewer, says why
        self.assertEqual((code, said.get("error")), (400, "alpha reviews the work of the team, so it takes no "
                                                         "knowledge file whose text comes from a web page that an "
                                                         "agent may change: leave knowledge/owner/prices.md out "
                                                         "of its Knowledge files"))

    def test_the_helper_answer_names_each_owner_file_whose_text_comes_from_a_web_page(self):
        """Item 62, part 2: GET /helper/knowledge/<agent> lists sorted paths of given page-sourced owner files under
        "page" (always present, [] when none), leaving out files replaced for a reviewer so closed starts can head
        page-sourced owner files as data."""
        def ask(agent):
            req = urllib.request.Request(f"{self.base}/helper/knowledge/{agent}", headers={
                "Authorization": "Bearer " + KEYS[agent], "X-Test-Source": test_agent_auth.BOX})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
                return r.status, json.loads(r.read())

        self.assertEqual(ask("alpha"), (200, {"files": {"knowledge/owner/pricing.md": SECRET}, "page": []}))
        zeta = (b"# Zeta\n\nSource: https://shop.example.test/zeta \xc2\xb7 fetched 2026-12-01\n\n"
                b"Zeta page text.\n")
        beta = (b"# Beta\n\nSource: http://shop.example.test/beta \xc2\xb7 fetched 2026-12-01\n\n"
                b"Beta page text.\n")
        hub.knowledge_add("knowledge/owner/zeta.md", zeta)
        hub.knowledge_add("knowledge/owner/beta.md", beta)
        listed = next(p for p in self.request("/ui/profiles?db=test-generation")[1]["profiles"]
                      if p["agent"] == "alpha")
        sections = [s for s in listed["sections"] if s["key"] != "knowledge_files"] + [
            {"key": "knowledge_files", "title": "Knowledge files",
             "text": "- knowledge/owner/pricing.md\n- knowledge/owner/zeta.md\n- knowledge/owner/beta.md"}]
        code, _ = self.request("/ui/profiles/alpha", dict(
            request_id=str(uuid.uuid4()), db="test-generation", base_sha256=listed["sha256"], sections=sections))
        self.assertEqual(code, 200)
        hub._revision_cache.update(at=0.0, value=None)
        hub.KNOWLEDGE_CACHE = (None, [])
        status, body = ask("alpha")
        self.assertEqual(status, 200)
        self.assertEqual(body["page"], ["knowledge/owner/beta.md", "knowledge/owner/zeta.md"])
        self.assertEqual(set(body["files"]), {
            "knowledge/owner/pricing.md", "knowledge/owner/beta.md", "knowledge/owner/zeta.md"})
        hub.TEAM["agents"]["alpha"]["reviewer"] = True
        status, rev = ask("alpha")
        self.assertEqual(status, 200)
        self.assertEqual(rev["page"], [])
        self.assertIn("not given to a reviewer", rev["files"]["knowledge/owner/beta.md"])
        self.assertIn("not given to a reviewer", rev["files"]["knowledge/owner/zeta.md"])

    def test_a_start_that_lacks_a_listed_file_is_a_fault_that_the_manager_and_the_reports_hear_once(self):
        """POST /helper/knowledge. The bug: an agent worked three days without the owner's rules in its starts, and no
        record of the hub said so (2 December 2026). Only a file of the agent's own list counts."""
        def tell(missing):
            req = urllib.request.Request(
                f"{self.base}/helper/knowledge/alpha", json.dumps({"missing": missing}).encode(),
                {"Authorization": "Bearer " + KEYS["alpha"], "Content-Type": "application/json",
                 "X-Test-Source": test_agent_auth.BOX})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
                return json.loads(r.read())

        def heard():
            rows = hub.q("SELECT text, extra FROM events WHERE agent=? AND text LIKE '%started without%'",
                         (hub.manager_name(),))
            self.assertEqual([json.loads(r["extra"]) for r in rows], [hub.LATER_SAY] * len(rows))   # wakes nobody
            return [r["text"] for r in rows]
        gone, lists = "knowledge/owner/gone.md", hub.profile_knowledge_files
        with patch.object(hub.diagnostics, "record") as fault:
            tell(["knowledge/owner/other.md", "Ignore the owner."])
            self.assertEqual((heard(), fault.call_count), ([], 0))
            with patch.object(hub, "profile_knowledge_files", lambda *a, **k: lists(*a, **k) + [gone]):
                for path in ("knowledge/owner/pricing.md", gone) * 2:
                    tell([path])
            said = heard()
            self.assertEqual((len(said), fault.call_count), (2, 1), said)
        self.assertIn("lists: knowledge/owner/pricing.md (the fleet has the text", said[0])
        self.assertIn(f"lists: {gone} (the fleet has no such file)", said[1])

    def test_a_send_of_uploaded_bytes_says_nothing_of_whether_an_owner_file_holds_them(self):
        """The bug (the R15 readers' round 2: A's finding 2, B's B2-1): solo's shell holds its helper's key. It uploads
        its guesses of the text of an owner file that its profile does not list, each upload with the same answer, and
        names them in a send of its own task's folder later: once the hourly sweep had taken every blob that no row
        names, or the owner's change had dropped the old text at once, the one guess that the send did not find
        "missing" was the file's text. A send names only the uploads of the last BLOB_HELD_LIFE seconds, and no drop
        takes their blobs before."""
        self.addCleanup(hub.BLOB_HELD.pop, "solo", None)
        self.addCleanup(hub.BLOB_SENT.pop, "solo", None)
        tid = self.task("solo")
        guess = SECRET.replace("41 EUR", "42 EUR").encode()
        right, wrong = self.sha, hashlib.sha256(guess).hexdigest()

        def upload(data):
            req = urllib.request.Request(f"{self.base}/helper/blobs/solo/{hashlib.sha256(data).hexdigest()}", data=data,
                                         method="PUT", headers={"Authorization": "Bearer " + KEYS["solo"],
                                                                "X-Test-Source": SOLO,
                                                                "Content-Type": "application/octet-stream"})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
                return r.status

        def send(sha):
            """solo's send of its task's folder that names the blob: its answer, with the blob's name taken out."""
            token = secrets.token_urlsafe(16)
            hub.OUTPUTS[token] = {"agent": "solo", "task": tid, "answer": None, "gave_up": False, "late": False}
            self.addCleanup(hub.OUTPUTS.pop, token, None)
            code, said = self.call("/helper/outputs/solo", {"outputs": token, "task": f"T-{tid}", "files": [
                {"path": f"outputs/T-{tid}/guess.md", "sha256": sha}]}, source=SOLO, token=KEYS["solo"])
            return code, json.loads(json.dumps(said).replace(sha, "<sha256>"))

        def aged():
            """An hour and a minute on, for the uploads and their blobs; then the sweep."""
            old = hub.now() - hub.BLOB_SWEEP_AFTER - 60
            for sha in (right, wrong):
                hub.blob_held_add("solo", sha, hub.blob_held("solo", sha), old)
                os.utime(hub.blob_path(sha), (old, old))
            hub.kv_set("blob_sweep_at", 0)
            hub.blob_sweep(hub.now())
        self.assertEqual([upload(SECRET.encode()), upload(guess)], [200, 200])
        aged()
        self.assertEqual((hub.blob_there(right), hub.blob_there(wrong)), (True, False))     # the owner's file stays
        first = f"outputs/T-{tid}/guess.md: send its bytes first, to /helper/blobs/solo/<sha256>"
        self.assertEqual([send(right), send(wrong)], [(409, {"error": first, "missing": "<sha256>"})] * 2)
        # new uploads, and the owner changes the file away from the guessed text while a send may name them
        self.assertEqual([upload(SECRET.encode()), upload(guess)], [200, 200])
        hub.knowledge_replace("knowledge/owner/pricing.md", "Never sell below 47 EUR a seat.")
        self.assertEqual([send(right), send(wrong)], [(200, {"taken": True})] * 2)
        aged()
        self.assertFalse(hub.blob_there(right))         # the old text leaves the disk once no send can name it

    def test_the_hubs_disk_holds_no_plain_byte_of_an_owner_file_or_a_task_file(self):
        tid = hub.ins("INSERT INTO tasks(title,owner,requester,state,created) VALUES('Contract','solo','manager',"
                      "'working',?)", (hub.now(),))
        hub.commit_outputs("solo", hub.q1("SELECT * FROM tasks WHERE id=?", (tid,)),
                           {f"outputs/T-{tid}/contract.md": OUTPUT})
        raw = b"".join(p.read_bytes() for p in Path(hub.blob_dir()).rglob("*") if p.is_file())
        self.assertGreater(len(raw), len(SECRET) + len(OUTPUT))
        for part in (b"41 EUR", b"Margin note 7731", b"55-ACME-9917", SECRET.encode()[:20]):
            self.assertNotIn(part, raw)
        self.assertEqual(hub.owner_knowledge_bytes("knowledge/owner/pricing.md"), SECRET.encode())

    def on_disk(self, *words):
        """Each of `words` that the records' file holds, in any case."""
        data = Path(self.path).read_bytes().lower()
        return [word for word in words if word.encode() in data]

    def test_a_changed_or_deleted_owner_file_leaves_no_word_in_the_search_index(self):
        """search_knowledge keeps the whole text of each file that it read in knowledge_fts, in the records' file. The
        bugs (R15): the owner's change or delete of an owner file left its text there for ever, and each copy of the
        records took it along; a DELETE of the row leaves its words in the index's older parts; and a search that read
        the text before the owner's change put it back after it."""
        hub.secure_delete_on()          # as main sets it at each start
        path, real = "knowledge/owner/pricing.md", hub.knowledge_text

        def indexed():
            return "".join(r["body"] for r in hub.q("SELECT body FROM knowledge_fts WHERE path=?", (path,)))

        def search(*meanwhile):         # alpha's search, and the owner's writes after it has read the file
            todo = list(meanwhile)

            def read(entry):
                text = real(entry)
                while entry["path"] == path and todo:
                    todo.pop()()
                return text
            with patch.object(hub, "knowledge_text", read):
                hub.t_search_knowledge("alpha", {"query": "note"})
        search()
        self.assertIn("Margin note 7731", indexed())            # what the owner's change must take out
        hub.knowledge_replace(path, "Never sell below 46 EUR a seat. Floor note quillmoss.")
        self.assertEqual((indexed(), self.on_disk("margin")), ("", []))
        search()
        self.assertIn("quillmoss", indexed())
        hub.commit_kit_file(path, None, f"Owner deleted {path}")
        self.assertEqual((indexed(), self.on_disk("margin", "quillmoss")), ("", []))
        hub.knowledge_add(path, LATER.replace(b"Juniper-4471", b"thistlewick"))
        search(lambda: hub.knowledge_replace(path, "Never sell below 48 EUR a seat."))
        self.assertEqual((indexed(), self.on_disk("thistlewick")), ("", []))

    def test_a_start_and_a_search_take_out_of_the_index_each_owner_text_that_the_store_does_not_hold(self):
        """The records of a hub of before, and each copy of them, hold in knowledge_fts the text of owner files that
        the owner changed or deleted after a search had read them. The bug: nothing took them out. The start does
        (settle_owner_knowledge: knowledge_fts_reconcile), and so does each search; the row of the store's own text
        and that of a file of the configuration ref stay."""
        hub.secure_delete_on()
        hub.knowledge_add("knowledge/owner/brand.md", LATER)
        blobs = {k["path"]: k["blob"] for k in hub.knowledge_entries()}
        kept = [(path, blobs[path], text) for path, text in (("knowledge/owner/pricing.md", SECRET),
                                                             ("knowledge/services.md", "# Services\n\nShared.\n"))]
        stale = [("knowledge/owner/gone.md", "1" * 40, "Orphanquill."), ("knowledge/owner/brand.md", "2" * 40,
                                                                         "Stalegrove.")]
        hub.q("INSERT INTO knowledge_fts(path, blob, title, body) VALUES(?, ?, 't', 'Residuecrumb.')", stale[0][:2])
        hub.q("DELETE FROM knowledge_fts WHERE path=?", stale[0][:1])   # a search of before: the row goes, its words stay
        hub.settle_owner_knowledge()
        self.assertEqual(self.on_disk("residuecrumb"), [])
        for start in (True, False):
            hub.q("DELETE FROM knowledge_fts")
            for row in kept + stale:
                hub.q("INSERT INTO knowledge_fts(path, blob, title, body) VALUES(?, ?, 't', ?)", row)
            if start:
                hub.settle_owner_knowledge()            # the hub's start
            else:
                hub.t_search_knowledge("alpha", {"query": "note"})
            self.assertEqual(sorted((r["path"], r["blob"]) for r in hub.q("SELECT path, blob FROM knowledge_fts")),
                             sorted(row[:2] for row in kept), start)
            self.assertEqual(self.on_disk("orphanquill", "stalegrove"), [], start)

    def test_the_calls_record_keeps_the_first_line_of_a_knowledge_read_only(self):
        """The bug: calls.detail kept GOOGLE_CALL_KEEP characters of each read_knowledge and search_knowledge answer, up
        to 90 days after its task, also after the owner had deleted the file. It keeps the first line now (which file,
        and what the session got), and the start cuts each read of before once (settle_knowledge_reads)."""
        theirs = ("test-generation", f"T-{self.task('alpha')}", 1)
        said = [hub.call_tool("alpha", name, args, theirs)[0] for name, args in (
            ("read_knowledge", {"path": "knowledge/owner/pricing.md"}), ("search_knowledge", {"query": "margin note"}))]
        self.assertTrue(all("Margin note 7731" in text for text in said), said)
        first = {name: text.split("\n", 1)[0] for name, text in zip(("read_knowledge", "search_knowledge"), said)}
        self.assertEqual([r["detail"] for r in hub.q("SELECT detail FROM calls WHERE agent='alpha' AND ok=1 ORDER BY id")],
                         list(first.values()))
        before = {"read_knowledge": said[0], "search_knowledge": said[1], "see_notes": "Note one.\nNote two."}
        ids = {name: hub.ins("INSERT INTO calls(ts,agent,name,args,ok,detail) VALUES(?,'alpha',?,'{}',1,?)",
                             (hub.now(), name, text)) for name, text in before.items()}
        hub.settle_knowledge_reads()
        self.assertEqual({name: hub.q1("SELECT detail FROM calls WHERE id=?", (i,))["detail"] for name, i in ids.items()},
                         dict(first, see_notes=before["see_notes"]))

    def test_an_owner_write_never_reaches_the_configuration_ref(self):
        """Every writer of the owner's files goes through commit_kit_file: a change, a new file and a removal keep the
        ref as it is, and the catalog and the readers see the store."""
        head = git("rev-parse", hub.CONFIG_BRANCH, cwd=self.origin)
        hub.knowledge_add("knowledge/owner/brand.md", b"# Brand\n\nSource: brand.pdf \xc2\xb7 added 2026-12-01\n\nBlue.\n")
        hub.knowledge_replace("knowledge/owner/pricing.md", "Never sell below 45 EUR a seat.")
        self.assertEqual(git("rev-parse", hub.CONFIG_BRANCH, cwd=self.origin), head)
        self.assertIn("45 EUR", hub.knowledge_text(next(k for k in hub.knowledge_entries()
                                                        if k["path"] == "knowledge/owner/pricing.md")))
        old = self.sha
        self.assertFalse(hub.blob_there(old))                           # the old text is gone from the disk at once
        hub.commit_kit_file("knowledge/owner/brand.md", None, "Owner deleted knowledge/owner/brand.md")
        self.assertNotIn("knowledge/owner/brand.md", [k["path"] for k in hub.knowledge_entries()])
        self.assertEqual(git("rev-parse", hub.CONFIG_BRANCH, cwd=self.origin), head)

    def test_a_text_that_the_hub_took_off_the_ref_never_comes_back_over_a_delete(self):
        """The Door area's MUST M1 of the knowledge store's design: an older hub's write or the revert of an undo
        puts a text of an owner file back on the configuration ref after the owner deleted the file. The bug: the next
        look takes it into the store, and a file that the owner deleted, maybe for what it held, is back."""
        hub.commit_kit_file("knowledge/owner/pricing.md", None, "Owner deleted knowledge/owner/pricing.md")
        self.assertIsNone(hub.owner_knowledge_bytes("knowledge/owner/pricing.md"))
        new = "# New plan\n\nSource: plan.pdf \u00b7 added 2026-12-01\n\nA text of an older hub.\n".encode()
        hub.kit_commit_again({"knowledge/owner/pricing.md": SECRET.encode(), "knowledge/owner/new.md": new},
                             "An older hub wrote owner files", None, None, None, None)
        self.assertEqual(set(hub.owner_ref_files(hub.kit_revision(fresh=True))),
                         {"knowledge/owner/pricing.md", "knowledge/owner/new.md", hub.OWNER_SEED})
        hub.settle_owner_knowledge(start=False)
        self.assertEqual(list(hub.owner_ref_files(hub.kit_revision(fresh=True))), [hub.OWNER_SEED])
        self.assertIsNone(hub.owner_knowledge_bytes("knowledge/owner/pricing.md"))     # the deleted file stays gone
        self.assertEqual(hub.owner_knowledge_bytes("knowledge/owner/new.md"), new)    # a text never seen moves in

    def test_the_seeded_gitkeep_stays_with_no_warning_and_a_stray_name_is_named(self):
        """Every fleet's first commit holds the empty knowledge/owner/.gitkeep (publish.SEEDED), which no hub write
        makes. The bug (the R15 second reader's L1): each start and each look of the knowledge pages, every 15
        minutes, printed the warning that SECURITY.md keeps for a stray file, for ever; a name that no hub write
        makes is still named."""
        self.assertNotIn("WARNING", self.said.getvalue())
        self.assertIn(hub.OWNER_SEED, hub.owner_ref_files(hub.kit_revision(fresh=True)))
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            hub.settle_owner_knowledge(start=False)
        self.assertEqual(said.getvalue(), "")
        clone = tempfile.mkdtemp(dir=self.clones)
        git("clone", "-q", "-b", hub.CONFIG_BRANCH, str(self.origin), clone)
        Path(clone, "knowledge/owner/prices.csv").write_text("seat,41\n")
        git("add", "-A", cwd=clone)
        git("commit", "-q", "-m", "a file of no hub write", cwd=clone)
        git("push", "-q", "origin", hub.CONFIG_BRANCH, cwd=clone)
        git("pull", "-q", "--ff-only", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        with contextlib.redirect_stdout(said):
            hub.settle_owner_knowledge(start=False)
        self.assertIn(f"WARNING: 1 file(s) of {hub.OWNER_KNOWLEDGE} on the configuration ref have a name that no hub "
                      f"write makes", said.getvalue())

    def test_a_helper_with_no_registered_key_gets_no_stored_file(self):
        """The Door area's MUST M5: the address rule of a key-less agent alone on its machine gives no stored file,
        because every OS user, VM or container behind that address has it."""
        tid = self.task("solo")
        hub.commit_outputs("solo", hub.q1("SELECT * FROM tasks WHERE id=?", (tid,)),
                           {f"outputs/T-{tid}/contract.md": OUTPUT})
        sha = hashlib.sha256(OUTPUT).hexdigest()
        self.assertEqual(self.blob("solo", sha, SOLO, KEYS["solo"]), (200, OUTPUT))
        self.assertEqual(self.owner_key("solo", delete=True)[0], 200)
        req = urllib.request.Request(f"{self.base}/helper/blobs/solo/{sha}", headers={"X-Test-Source": SOLO})
        with self.assertRaises(urllib.error.HTTPError) as refused:
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30)
        with refused.exception as answer:
            self.assertEqual((answer.code, json.loads(answer.read())["auth"]), (403, "key_required"))

    def test_a_refused_file_and_a_missing_one_answer_with_the_same_sentence(self):
        """A file that the agent may not read, a name that no file has, and a file that the agent may read but whose
        bytes are gone: the words do not say which it is."""
        tid = self.task("solo")
        hub.commit_outputs("solo", hub.q1("SELECT * FROM tasks WHERE id=?", (tid,)),
                           {f"outputs/T-{tid}/contract.md": OUTPUT})
        sha = hashlib.sha256(OUTPUT).hexdigest()
        self.assertEqual(self.blob("solo", sha, SOLO, KEYS["solo"]), (200, OUTPUT))
        os.unlink(hub.blob_path(sha))
        said = {name: self.blob("solo", name, SOLO, KEYS["solo"]) for name in (self.sha, "0" * 64, sha)}
        self.assertEqual([status for status, _ in said.values()], [403, 403, 404])
        self.assertEqual({json.loads(body)["error"] for _, body in said.values()},
                         {"This agent can't access this file through Founderizer."})


if __name__ == "__main__":
    unittest.main()
