"""Owner feature secrets: the two kinds of the catalog, Add secret's one hub step, one-click grants (use and read) and
the vault's read route. In-process hub and temporary Git repositories; no helper, vault or AI call."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

from unittest.mock import patch

import hub
from test_agent_auth import GRANT_TEAM, STORE, VaultAccess, sha
from test_setup import git
from test_ui_api import OwnerAPI

LOGIN = "bws://11111111-2222-4333-8444-55555555555b"
KEY = "bws://21111111-2222-4333-8444-55555555555b"
NEW = "bws://31111111-2222-4333-8444-55555555555b"
TEAM = dict(json.loads(json.dumps(GRANT_TEAM)), logins={
    LOGIN: {"title": "shop.test · admin", "kind": "login"},
    KEY: {"title": "OPENAI_API_KEY", "kind": "api_key", "env": "OPENAI_API_KEY"}})
VALUE = "sk-test-Pr4ct!ce-2026"


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(Grants(name) for name in Grants.__dict__ if name.startswith("test_"))


class Grants(VaultAccess):
    def setUp(self):
        OwnerAPI.setUp(self)
        self.root = Path(tempfile.mkdtemp(prefix="fleet-grants-"))
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.root)])
        seed = self.root / "seed"
        seed.mkdir()
        (seed / "team.json").write_text(json.dumps(TEAM, indent=2) + "\n")
        git("init", "-q", str(seed))
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "seed", cwd=seed)
        git("clone", "-q", "--bare", str(seed), str(self.root / "origin.git"))
        git("clone", "-q", str(self.root / "origin.git"), str(self.root / "kit"))
        hub.CFG["team_path"] = str(self.root / "kit" / "team.json")
        self.addCleanup(hub.CFG.pop, "team_path", None)
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = json.loads(json.dumps(TEAM))
        hub.CFG.update(silence=180, question_wait=120, manager_silence=120, stop_after=60, offline_after=90, tick=5)
        for agent in ("alpha", "beta", "lone"):
            hub.ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,'owner')", (agent, sha(agent), hub.now()))
            self.report(agent)
        # A central vault that answers and holds the owner's recovery key, as the hub last read it: without one, Add
        # secret's hub step refuses (DevOps plan V1, test_central_vault.py)
        central = patch.dict(hub.CENTRAL, dict(hub.CENTRAL_START, status={"recovery": "age1" + "e" * 58},
                                               read_at=hub.now()), clear=True)
        central.start()
        self.addCleanup(central.stop)

    def commits(self):
        return int(git("rev-list", "--count", "HEAD", cwd=self.root / "kit"))

    def grant(self, login, agent, grant, request_id=None):
        return self.request("/ui/secrets/grant", {"request_id": request_id or str(uuid.uuid4()), "db": "test-generation",
                                                  "login": login, "agent": agent, "grant": grant})

    def add(self, **fields):
        return self.request("/ui/secrets/add", dict({"request_id": str(uuid.uuid4()), "db": "test-generation"}, **fields))

    def vault_call(self, agent, path, body):
        """A call of the agent's vault, from its machine and with its key (the key of each test agent is its name)."""
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + agent}
        return self.request(f"/helper/vault/{agent}/{path}", body, headers=headers, source=hub.address_of(agent))

    def prints(self, login, value=VALUE):
        salt = self.request(f"/ui/secrets/salts?db=test-generation&login={login}")[1]["password"]
        return [{"kind": "password", "hash": hashlib.sha256((salt + value).encode()).hexdigest(), "len": len(value)}]

    def test_a_new_value_of_an_app_s_setting_on_a_host_is_refused_and_a_plain_key_s_passes(self):
        """A door key of one setting of an app on a host (app:<app>:<NAME>) keeps its old value in the app's own
        settings file, which no route writes again. A new value saved here would reach the vault and never the app,
        so the owner would believe that he replaced it while the agent's next call fails with the old one. The
        replace is refused before anything is registered or committed, also for a token that the door uses under a
        provider's name too (a check of only one name of the key lets it through), and also in an import (which had
        no such check: the app's Replace was refused, and an import of the same reference passed); a replace of a
        plain API key still passes."""
        setting, other = "bws://71111111-2222-4333-8444-55555555555b", "sk-test-0ther-V4lue-2026"
        token = "bws://71111111-2222-4333-8444-55555555555c"
        team = self.committed()
        team["logins"][setting] = {"title": "DOOR_APP_SHOP_STRIPE_SECRET_KEY", "kind": "api_key",
                                   "env": "DOOR_APP_SHOP_STRIPE_SECRET_KEY"}
        team["logins"][token] = {"title": "DOOR_CLOUDFLARE_ACME_KEY", "kind": "api_key",
                                 "env": "DOOR_CLOUDFLARE_ACME_KEY"}
        team["door"] = {"address": "127.0.0.20", "secrets": [setting, token],
                        "credentials": {"app:shop:STRIPE_SECRET_KEY": {"secret": setting},
                                        "cloudflare:acme": {"secret": token},
                                        "app:shop:CLOUDFLARE_API_TOKEN": {"secret": token}}}
        (self.root / "kit" / "team.json").write_text(json.dumps(team, indent=2) + "\n")
        git("commit", "-q", "-am", "the door holds a setting of an app", cwd=self.root / "kit")
        git("push", "-q", "origin", "HEAD", cwd=self.root / "kit")
        hub._revision_cache.update(at=0.0, value=None)
        before = self.commits()
        code, answer = self.add(login=setting, title="DOOR_APP_SHOP_STRIPE_SECRET_KEY", kind="api_key",
                                env="DOOR_APP_SHOP_STRIPE_SECRET_KEY", fingerprints=self.prints(setting, other))
        self.assertEqual((code, answer.get("code"), answer.get("names")),
                         (409, "secret_app_setting", {"name": "DOOR_APP_SHOP_STRIPE_SECRET_KEY"}), answer)
        code, answer = self.add(login=token, title="DOOR_CLOUDFLARE_ACME_KEY", kind="api_key",
                                env="DOOR_CLOUDFLARE_ACME_KEY", fingerprints=self.prints(token, other))
        self.assertEqual((code, answer.get("names")), (409, {"name": "DOOR_CLOUDFLARE_ACME_KEY"}), answer)
        entries = [{"login": ref, "title": env, "kind": "api_key", "env": env, "fingerprints": self.prints(ref, other)}
                   for ref, env in ((setting, "DOOR_APP_SHOP_STRIPE_SECRET_KEY"), (token, "DOOR_CLOUDFLARE_ACME_KEY"))]
        code, receipt = self.importing(entries)
        self.assertEqual(code, 200, receipt)
        self.assertEqual([(r["status"], r["error"]) for r in receipt["results"]],
                         [(409, hub.refusal_words.words("secret_app_setting", {"name": env}))
                          for env in ("DOOR_APP_SHOP_STRIPE_SECRET_KEY", "DOOR_CLOUDFLARE_ACME_KEY")])
        self.assertEqual(self.commits(), before)
        self.assertFalse(hub.secret_hit("the key is " + other))         # nothing was registered for them
        code, receipt = self.add(login=KEY, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY",
                                 fingerprints=self.prints(KEY, other))
        self.assertEqual((code, receipt["stored"]), (200, 1), receipt)

    def test_add_registers_the_fingerprints_and_the_catalog_entry_in_one_commit(self):
        self.assertIn("secret_grants", self.request()[1]["ui_features"])
        before = self.commits()
        body = dict(login=NEW.upper().replace("BWS", "bws"), title="GITHUB_PAT", kind="api_key", env="GITHUB_PAT",
                    fingerprints=self.prints(NEW))
        self.assertFalse(hub.secret_hit("the key is " + VALUE))
        code, receipt = self.add(**body)
        self.assertEqual((code, receipt["login"], receipt["stored"], receipt["known"], receipt["changed"]),
                         (200, NEW, 1, 0, True), receipt)
        self.assertEqual(self.commits(), before + 1)
        self.assertEqual(self.committed()["logins"][NEW], {"title": "GITHUB_PAT", "kind": "api_key", "env": "GITHUB_PAT"})
        self.assertTrue(hub.secret_hit("the key is " + VALUE))
        again = self.add(**body)[1]                         # the same step again: found, nothing committed
        self.assertEqual((again["stored"], again["known"], again["changed"]), (0, 1, False))
        self.assertEqual(self.commits(), before + 1)
        login = "bws://41111111-2222-4333-8444-55555555555b"
        code, receipt = self.add(login=login, title="shop.test · owner", kind="login")    # a short value: no fingerprint
        self.assertEqual((code, receipt["stored"], receipt["changed"]), (200, 0, True), receipt)
        catalog = self.team()["logins"]
        self.assertEqual(catalog[NEW], {"title": "GITHUB_PAT", "kind": "api_key", "env": "GITHUB_PAT", "protected": True,
                                        "grants": {}, "deliveries": {}})       # central_vault: none yet
        self.assertEqual(catalog[login], {"title": "shop.test · owner", "kind": "login", "protected": False, "grants": {},
                                          "deliveries": {}})
        for bad in (dict(body, env="FLEET_SESSION_TOKEN"), dict(body, env="PATH"), dict(body, env="ANTHROPIC_API_KEY"),
                    dict(body, env="openai_key"), dict(body, env="X" * 61), dict(body, kind="login"),
                    dict(body, env=None), dict(body, kind="note"), dict(body, value=VALUE), dict(body, title=""),
                    dict(body, login="sealed:4"), dict(body, fingerprints=self.prints(NEW) * 2)):
            with self.subTest(bad={k: v for k, v in bad.items() if k != "fingerprints"}):
                self.assertEqual(self.add(**bad)[0], 400)
        self.assertNotIn(VALUE, json.dumps([dict(r) for r in hub.q("SELECT * FROM ui_controls")]))

    # ---- an import: all of its entries in one command and one commit (owner feature secrets_import)
    def importing(self, entries, request_id=None, **fields):
        return self.request("/ui/secrets/import", dict({"request_id": request_id or str(uuid.uuid4()),
                                                        "db": "test-generation", "secrets": entries}, **fields))

    @staticmethod
    def ref(n):
        return f"bws://{n:08x}-2222-4333-8444-55555555555b"

    def key(self, n, env, value):
        return {"login": self.ref(n), "title": env, "kind": "api_key", "env": env,
                "fingerprints": self.prints(self.ref(n), value)}

    def test_an_import_adds_all_its_entries_in_one_commit_with_an_answer_for_each(self):
        self.assertIn("secrets_import", self.request()[1]["ui_features"])
        before = self.commits()
        values = [f"sk-example-{n}-Pr4ct!ce-2026" for n in range(3)]
        entries = [self.key(0x51 + n, f"EXAMPLE_{n}_API_KEY", values[n]) for n in range(3)] + \
            [{"login": self.ref(0x60), "title": "shop.test · editor", "kind": "login"}]     # a short value: no print
        code, receipt = self.importing(entries)
        self.assertEqual(code, 200, receipt)
        self.assertEqual([(r["login"], r["stored"], r["known"], r["changed"]) for r in receipt["results"]],
                         [(self.ref(0x51), 1, 0, True), (self.ref(0x52), 1, 0, True), (self.ref(0x53), 1, 0, True),
                          (self.ref(0x60), 0, 0, True)])
        self.assertTrue(receipt["changed"])
        self.assertEqual(self.commits(), before + 1)                    # one commit, not one for each entry
        logins = self.committed()["logins"]
        self.assertEqual(logins[self.ref(0x52)], {"title": "EXAMPLE_1_API_KEY", "kind": "api_key",
                                                   "env": "EXAMPLE_1_API_KEY"})
        self.assertEqual(logins[self.ref(0x60)], {"title": "shop.test · editor", "kind": "login"})
        self.assertTrue(all(hub.secret_hit(f"the key is {value}") for value in values))
        code, again = self.importing(entries)                           # the same step again: found, nothing committed
        self.assertEqual(code, 200, again)
        self.assertEqual([(r["stored"], r["known"], r["changed"]) for r in again["results"]],
                         [(0, 1, False)] * 3 + [(0, 0, False)])
        self.assertEqual((again["changed"], self.commits()), (False, before + 1))
        self.assertNotIn(values[0], json.dumps([dict(r) for r in hub.q("SELECT * FROM ui_controls")]))

    def test_an_import_refuses_an_entry_alone_and_takes_the_others(self):
        self.assertEqual(self.add(**self.key(0x70, "EXAMPLE_HELD_KEY", "sk-example-held-2026"))[0], 200)
        before = self.commits()
        good, twin = self.key(0x71, "EXAMPLE_SHOP_KEY", "sk-example-shop-2026"), self.key(0x72, "EXAMPLE_SHOP_KEY", "x" * 20)
        entries = [good, twin, dict(self.key(0x73, "PATH", "y" * 20)), dict(good),
                   self.key(0x74, "EXAMPLE_HELD_KEY", "z" * 20), self.key(0x75, "EXAMPLE_MAIL_KEY", "sk-example-mail-2026")]
        code, receipt = self.importing(entries)
        self.assertEqual(code, 200, receipt)
        said = [(r["login"], r.get("status"), r.get("changed")) for r in receipt["results"]]
        self.assertEqual(said, [(self.ref(0x71), None, True),
                                (self.ref(0x72), 409, None),            # its name is the entry's before it
                                (self.ref(0x73), 400, None),            # PATH is a variable that a session sets itself
                                (self.ref(0x71), 400, None),            # the same reference twice in one list
                                (self.ref(0x74), 409, None),            # its name is a key that the list holds
                                (self.ref(0x75), None, True)])
        self.assertIn("The list already has an API key named EXAMPLE_SHOP_KEY", receipt["results"][1]["error"])
        self.assertIn("this reference is in the list twice", receipt["results"][3]["error"])
        self.assertEqual(self.commits(), before + 1)
        logins = self.committed()["logins"]
        self.assertEqual((self.ref(0x71) in logins, self.ref(0x72) in logins, self.ref(0x74) in logins,
                          self.ref(0x75) in logins), (True, False, False, True))
        self.assertFalse(hub.secret_hit("the key is " + "x" * 20))         # a refused entry registers nothing

    def test_no_value_of_an_import_goes_into_a_title_whatever_the_order(self):
        """A login whose user name is an API key of the same export: before, with the login first, its title went into
        team.json with the key in it. The route checks each title against the list's own fingerprints too, before the
        hub keeps the command, so neither team.json nor the command's record holds the key."""
        key_value = "sk-example-basic-Pr4ct!ce-2026"
        login = {"login": self.ref(0x91), "title": f"acme.example.test · {key_value}", "kind": "login"}
        code, receipt = self.importing([login, self.key(0x92, "EXAMPLE_BASIC_KEY", key_value)])
        self.assertEqual(code, 200, receipt)
        self.assertEqual([(r["login"], r.get("status"), r.get("changed")) for r in receipt["results"]],
                         [(self.ref(0x91), 422, None), (self.ref(0x92), None, True)])
        logins = self.committed()["logins"]
        self.assertEqual((self.ref(0x91) in logins, self.ref(0x92) in logins), (False, True))
        self.assertNotIn(key_value, (self.root / "kit" / "team.json").read_text())
        # A title with a value that the hub knows already gets its own refusal, and the rest of the list goes on.
        other = {"login": self.ref(0x93), "title": f"shop.example.test · {key_value}", "kind": "login"}
        code, receipt = self.importing([other, self.key(0x94, "EXAMPLE_NEXT_KEY", "sk-example-next-2026")])
        self.assertEqual(code, 200, receipt)
        self.assertEqual([(r["login"], r.get("status")) for r in receipt["results"]],
                         [(self.ref(0x93), 422), (self.ref(0x94), None)])
        self.assertNotIn(key_value, json.dumps([dict(r) for r in hub.q("SELECT * FROM ui_controls")]))

    def test_an_entry_past_the_lists_room_is_refused_alone(self):
        entries = [{"login": self.ref(0xa0 + n), "title": f"site{n}.example.test · editor", "kind": "login"} for n in range(3)]
        entries.insert(1, "not an object")
        with patch.object(hub, "CATALOG_MOST", 4):                    # the list holds two: room for two more
            code, receipt = self.importing(entries)
        self.assertEqual(code, 200, receipt)
        self.assertEqual([(r["login"], r.get("status")) for r in receipt["results"]],
                         [(self.ref(0xa0), None), (None, 400), (self.ref(0xa1), None), (self.ref(0xa2), 400)])
        self.assertEqual(receipt["results"][3]["error"], "The list has 4 secrets and takes no more.")
        self.assertEqual(len(self.committed()["logins"]), 4)

    def test_an_import_list_that_is_not_valid_is_refused_whole(self):
        before = self.commits()
        one = [self.key(0x80, "EXAMPLE_ONE_KEY", "sk-example-one-2026")]
        many = [{"login": self.ref(0x100 + n), "title": f"site{n}.test · editor", "kind": "login"} for n in range(257)]
        for fields, entries in (({}, None), ({}, []), ({}, many), ({}, "not a list"), ({"logins": one}, one)):
            with self.subTest(fields=fields, entries=None if entries is None else str(entries)[:40]):
                body = dict({"request_id": str(uuid.uuid4()), "db": "test-generation"}, **fields)
                if entries is not None:
                    body["secrets"] = entries
                self.assertEqual(self.request("/ui/secrets/import", body)[0], 400)
        with patch.dict(hub.CENTRAL, dict(hub.CENTRAL_START, status=None, read_at=None), clear=True):
            self.assertEqual(self.importing(one)[0], 503)                  # no central vault: no value could go on
        self.assertEqual(self.commits(), before)

    def test_a_click_gives_and_takes_back_a_secret_and_read_is_only_for_an_api_key(self):
        before = self.commits()
        self.assertIn("not given it to you", hub.grant_refusal("alpha", KEY))
        code, receipt = self.grant(KEY, "alpha", "use")
        self.assertEqual((code, receipt["changed"], receipt["vault"], receipt["updates_requested"]),
                         (200, True, None, []), receipt)
        self.assertEqual(self.committed()["agents"]["alpha"]["secrets"], {KEY: "use"})
        self.assertIsNone(hub.grant_refusal("alpha", KEY))         # the grant gives the use, as a profile line does
        self.assertEqual(hub.read_secrets("alpha"), [])
        self.assertEqual(self.grant(KEY, "alpha", "use")[1]["changed"], False)      # the same click again: no commit
        self.assertEqual(self.commits(), before + 1)
        code, receipt = self.grant(KEY, "alpha", "read")
        self.assertEqual((code, receipt["updates_requested"]), (200, ["alpha"]), receipt)   # its helper starts sessions
        self.assertEqual(hub.read_secrets("alpha"), [(KEY, "OPENAI_API_KEY")])
        self.assertEqual(self.team()["logins"][KEY]["grants"], {"alpha": "read"})
        code, answer = self.grant(LOGIN, "alpha", "read")
        self.assertEqual((code, answer["error"]), (400, "only an API key can be read; an agent uses a login without seeing it"))
        self.assertEqual(self.grant(LOGIN, "alpha", "use")[0], 200)
        code, answer = self.request("/ui/team/logins", dict(request_id=str(uuid.uuid4()), db="test-generation",
                                                            base_sha256=self.team()["sha256"], login=KEY, delete=True))
        self.assertEqual((code, answer["agents"]), (409, ["alpha"]), answer)        # a granted secret stays
        code, receipt = self.grant(KEY, "alpha", None)
        self.assertEqual((code, receipt["changed"]), (200, True), receipt)
        self.assertEqual(self.committed()["agents"]["alpha"]["secrets"], {LOGIN: "use"})
        self.grant(LOGIN, "alpha", None)
        self.assertNotIn("secrets", self.committed()["agents"]["alpha"])
        # A new title keeps the kind and the variable name.
        code, _ = self.request("/ui/team/logins", dict(request_id=str(uuid.uuid4()), db="test-generation",
                                                       base_sha256=self.team()["sha256"], login=KEY, title="OpenAI"))
        self.assertEqual(self.committed()["logins"][KEY], {"title": "OpenAI", "kind": "api_key", "env": "OPENAI_API_KEY"})
        for login, agent, grant, code in ((KEY, "nobody", "use", 404), (NEW, "alpha", "use", 404),
                                          (KEY, "alpha", "write", 400), ("sealed:4", "alpha", "use", 400)):
            with self.subTest(agent=agent, grant=grant):
                self.assertEqual(self.grant(login, agent, grant)[0], code)

    def test_a_grant_turns_on_broker_access_when_the_machine_vault_is_ready(self):
        code, receipt = self.grant(LOGIN, "beta", "use")
        self.assertEqual((code, receipt["vault"], receipt["updates_requested"]),
                         (200, {"before": "none", "after": "broker"}, ["beta"]), receipt)
        team = self.committed()
        self.assertEqual((team["agents"]["beta"]["vault"], team["agents"]["beta"]["vault_recipient"], team["vault_stores"],
                          team["agents"]["beta"]["secrets"]), ("broker", STORE, {"box": STORE}, {LOGIN: "use"}))
        # lone is alone on its machine and nothing is recorded for it. With no broker there, its machine has no
        # store to give and the grant waits.
        self.report("lone", recipient=None)
        code, receipt = self.grant(LOGIN, "lone", "use")
        self.assertEqual((code, receipt["changed"], receipt["vault"]),
                         (200, True, {"before": "none", "after": "none", "missing": ["no_vault_store"]}), receipt)
        self.assertEqual(self.committed()["agents"]["lone"]["vault"], "none")
        self.assertEqual(self.grant(LOGIN, "lone", "use")[1]["changed"], False)
        # Once its broker answers, the key it reports is the one the grant pins (hub.offered_store), so the first
        # broker access on a machine is possible at all - which is what installing a broker with the machine needs.
        self.report("lone")
        code, receipt = self.grant(LOGIN, "lone", "use")
        self.assertEqual((code, receipt["vault"]), (200, {"before": "none", "after": "broker"}), receipt)
        team = self.committed()
        self.assertEqual((team["vault_stores"]["lone"], team["agents"]["lone"]["vault_recipient"]), (STORE, STORE))
        self.assertIsNone(self.grant(LOGIN, "filer", "use")[1]["vault"])         # vault files: nothing to turn on
        self.assertIsNone(self.grant(LOGIN, "manager", "use")[1]["vault"])
        code, receipt = self.grant(KEY, "manager", "read")       # the hub machine's own helper is not asked to update
        self.assertEqual((code, receipt["changed"], receipt["updates_requested"]), (200, True, []), receipt)

    def test_the_vault_reads_only_the_api_keys_that_the_agent_may_read(self):
        self.grant(KEY, "alpha", "read")
        self.grant(LOGIN, "alpha", "use")
        code, answer = self.vault_call("alpha", "read", {})
        salts = self.request(f"/ui/secrets/salts?db=test-generation&login={KEY}")[1]
        self.assertEqual((code, answer), (200, {"ok": True, "secrets": [
            {"login": KEY, "env": "OPENAI_API_KEY", "fingerprint_salts": {"password": salts["password"],
                                                                          "totp": salts["totp"]}}]}))
        code, receipt = self.vault_call("alpha", "fingerprints", {"login": KEY, "fingerprints": self.prints(KEY)})
        self.assertEqual((code, receipt["login"], receipt["stored"], receipt["known"]), (200, KEY, 1, 0), receipt)
        self.assertTrue(hub.secret_hit("echo " + VALUE))
        code, answer = self.vault_call("alpha", "fingerprints", {"login": LOGIN, "fingerprints": self.prints(LOGIN)})
        self.assertEqual((code, answer["error"]), (409, "alpha may not read this secret"))
        self.assertEqual(self.vault_call("alpha", "fingerprints", {"login": KEY, "fingerprints": []})[0], 400)
        self.assertEqual(self.vault_call("beta", "read", {}), (409, {"error": "beta has no credential access"}))
        code, answer = self.request("/helper/vault/alpha/read", {}, headers={"Content-Type": "application/json"},
                                    source=hub.address_of("alpha"))
        self.assertEqual(code, 403, answer)             # alpha shares its machine: only its key names it
        self.assertEqual(self.request("/helper/vault/filer/read", {}, source=hub.address_of("filer")),
                         (200, {"ok": True, "secrets": []}))    # alone on its machine, without a key: the address rule

    def test_the_vault_route_takes_few_new_fingerprints_of_one_agent_and_of_one_login(self):
        """An agent's own machine registers the fingerprints of a login that its vault reads, and each new row is
        searched for in every text that the hub holds and stays as long as the hub. So the route takes at most
        HELPER_PRINTS_HOUR new rows of one agent's vault in an hour, and none past HELPER_PRINTS_LOGIN rows of one
        login (the security reader's fourth SHOULD on the practice key window, 28 November 2026). Bugs: a loop of
        posts from one machine adds a row each time; the bound counts a value that the hub holds, so a vault that
        reads its login again is refused and its work stops; one agent's posts use up another's hour; the hour never
        ends; the owner's own save is bounded too, so a login past the bound can never be protected again."""
        self.grant(KEY, "alpha", "read")
        self.grant(KEY, "beta", "read")
        post = lambda agent, n: self.vault_call(agent, "fingerprints", {"login": KEY, "fingerprints": self.prints(
            KEY, f"sk-test-value-{n:04d}")})
        salts = self.request(f"/ui/secrets/salts?db=test-generation&login={KEY}")[1]
        three = [{"kind": kind, "hash": hashlib.sha256((salts[kind] + f"sk-test-three-{kind}{n}").encode()).hexdigest(),
                  "len": 21} for kind, n in (("password", 0), ("totp", 1), ("totp", 2))]
        clock = [1000.0]
        with patch.object(hub, "now", lambda: clock[0]), patch.object(hub, "HELPER_PRINTS_LOGIN", 1000):
            code, answer = self.vault_call("alpha", "fingerprints", {"login": KEY, "fingerprints": three})
            self.assertEqual((code, answer.get("stored")), (200, 3), answer)    # three new rows count three
            for n in range(hub.HELPER_PRINTS_HOUR - 3):
                self.assertEqual(post("alpha", n)[0], 200, n)
            self.assertEqual(len(json.loads(hub.kv_get(hub.HELPER_PRINTS_KV + "alpha"))), hub.HELPER_PRINTS_HOUR)
            code, answer = post("alpha", 999)
            self.assertEqual(code, 429, answer)
            self.assertIn("try again in 60 minutes", answer["error"])
            clock[0] += 1800.5
            self.assertIn("try again in 30 minutes", post("alpha", 999)[1]["error"])      # rounded up
            clock[0] -= 1800.5
            said = hub.q1("SELECT COUNT(*) AS n FROM log WHERE agent='alpha' AND what LIKE 'the hub refused%'")["n"]
            self.assertEqual(said, 1)                           # a loop of refused posts writes one line an hour
            made = "bws://91111111-2222-4333-8444-55555555555b"
            item = [{"kind": "password", "hash": "d" * 64, "len": 20}]
            with hub.LOCK:                                      # a made login's first registration passes the 30
                self.assertIsNone(hub.helper_prints_refusal("alpha", made, item, clock[0], first_free=True))
                hub.kv_set(hub.HELPER_PRINTS_KV + "alpha", json.dumps([clock[0]] * hub.HELPER_PRINTS_HOUR_MOST))
                refused = hub.helper_prints_refusal("alpha", made, item, clock[0], first_free=True)
                self.assertEqual(refused[0], 429, refused)       # but not the most of an hour: jobs come in a loop
                hub.kv_set(hub.HELPER_PRINTS_KV + "alpha", json.dumps([clock[0]] * hub.HELPER_PRINTS_HOUR))
            code, answer = post("alpha", 0)
            self.assertEqual((code, answer.get("stored"), answer.get("known")), (200, 0, 1), answer)
            self.assertEqual(post("beta", 500)[0], 200)         # another agent's vault has an hour of its own
            clock[0] += 3599
            self.assertEqual(post("alpha", 998)[0], 429)
            clock[0] += 1
            self.assertEqual(post("alpha", 998)[0], 200)        # the hour of the first rows has ended
        # another login's rows count for that login alone
        hub.register_fingerprints(LOGIN, [{"kind": "password", "hash": f"{n:064x}", "len": 20} for n in range(3)])
        held = hub.q1("SELECT COUNT(*) AS n FROM secrets WHERE label LIKE ?", (KEY + " %",))["n"]
        with patch.object(hub, "now", lambda: clock[0] + 7200), patch.object(hub, "HELPER_PRINTS_LOGIN", held + 1):
            self.assertEqual(post("alpha", 996)[0], 200)
            code, answer = post("alpha", 997)
            self.assertEqual(code, 409, answer)
            self.assertIn("saves its value again", answer["error"])
            self.assertEqual(post("alpha", 995)[0], 409)        # its 409 again in this hour writes no line
            hub.register_fingerprints(NEW, [{"kind": "password", "hash": f"{n:064x}", "len": 20}
                                            for n in range(100, 101 + held)])
            with hub.LOCK:                                      # but another login's 409 writes one of its own
                self.assertEqual(hub.helper_prints_refusal("alpha", NEW, [{"kind": "password", "hash": "e" * 64,
                                                                           "len": 20}], clock[0] + 7200)[0], 409)
            said = hub.q1("SELECT COUNT(*) AS n FROM log WHERE agent='alpha' AND what LIKE 'the hub refused%'")["n"]
            self.assertEqual(said, 3)                           # the hour's 429, and one 409 of each login
            self.assertEqual(post("alpha", 3)[0], 200)          # a value that the hub holds goes on
            owner = self.request("/ui/secrets/fingerprints", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                              "login": KEY, "fingerprints": self.prints(
                                                                  KEY, "sk-test-value-0997")})
            self.assertEqual(owner[0], 200, owner)              # the owner's own save has no bound
            code, answer = post("alpha", 997)
            self.assertEqual((code, answer.get("known")), (200, 1), answer)

    def test_a_server_that_rotates_its_token_keeps_only_the_newest_rows_of_it(self):
        """A connected MCP server that rotates its refresh token gives a new one at each refresh, and the one before
        ends then. Each new token is a login of the hub's, which every text is searched for again, so only the newest
        MCP_TOKEN_ROWS of one server's token stay (the security reader of the fingerprint route's bound, 28 November
        2026). A Connect drops none: the token before it may still be valid at the server. Bugs: each refresh adds a
        row for ever; the newest token is not masked; another server's token, the server's client secret or a token
        of a Connect goes too."""
        token = lambda n: f"rotated-refresh-token-{n:04d}"
        with hub.LOCK:
            hub.mcp_fingerprints("crm", token(0), "crm-client-secret-0001")          # its Connect
            for n in range(6):                                  # a server's Connects: the one before may be valid
                hub.mcp_fingerprints("shop", f"shop-refresh-token-{n:04d}", "")
            for n in range(1, 10):
                hub.mcp_fingerprints("crm", token(n), "", rotated=True)
        rows = lambda kind: hub.q1("SELECT COUNT(*) AS n FROM secrets WHERE label=?", (f"mcp {kind}",))["n"]
        self.assertEqual((rows("token crm"), rows("client-secret crm"), rows("token shop")), (hub.MCP_TOKEN_ROWS, 1, 6))
        self.assertTrue(hub.secret_hit("the token is " + token(9)))
        self.assertTrue(hub.secret_hit("the token is shop-refresh-token-0000"))
        self.assertTrue(hub.secret_hit("the secret is crm-client-secret-0001"))
        self.assertFalse(hub.secret_hit("the token is " + token(0)))         # ended at its rotation

    def test_team_json_takes_two_kinds_and_grants_of_the_catalog_only(self):
        team = json.loads(json.dumps(TEAM))
        hub.validate_team(team)
        for logins in ({KEY: {"title": "K", "kind": "api_key"}}, {KEY: {"title": "K", "env": "OPENAI_API_KEY"}},
                       {KEY: {"title": "K", "kind": "api_key", "env": "HOME"}}, {KEY: {"title": "K", "kind": "note"}},
                       {KEY: {"title": "K", "kind": "login", "env": "OPENAI_API_KEY"}}):
            with self.subTest(logins=logins), self.assertRaises(ValueError):
                hub.validate_team(dict(team, logins=logins))
        for grants in ({NEW: "use"}, {LOGIN: "read"}, {KEY: "write"}, [KEY], {KEY.upper(): "use"}):
            with self.subTest(grants=grants), self.assertRaises(ValueError):
                bad = json.loads(json.dumps(team))
                bad["agents"]["alpha"]["secrets"] = grants
                hub.validate_team(bad)
        twice = json.loads(json.dumps(team))
        twice["logins"][NEW] = dict(team["logins"][KEY], title="OpenAI 2")
        twice["agents"]["alpha"]["secrets"] = {KEY: "read", NEW: "use"}
        hub.validate_team(twice)
        twice["agents"]["alpha"]["secrets"][NEW] = "read"           # two values for one variable name
        with self.assertRaisesRegex(ValueError, "Agent alpha has two keys named OPENAI_API_KEY"):
            hub.validate_team(twice)

    def second_key(self):
        """A second API key of the catalog with the variable name of KEY, as a second Save of Add secret made one
        until 13 November 2026. The hub refuses a new one since, so this is a list from before."""
        with patch.object(hub, "key_named", lambda team, name, but=None: []):
            code, receipt = self.add(login=NEW, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY",
                                     fingerprints=self.prints(NEW, "sk-test-0ther-V4lue-2026"))
        self.assertEqual((code, receipt["changed"]), (200, True), receipt)

    def test_the_list_takes_no_second_key_of_one_name_and_a_list_from_before_stays_writable(self):
        """The owner, 13 November 2026: "having 2 keys named the same should not be possible". Each path that makes a
        key ends in this one hub step (Add secret, a request's card, an import), so the refusal is here."""
        before, other = self.commits(), "sk-test-0ther-V4lue-2026"
        code, answer = self.add(login=NEW, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY",
                                fingerprints=self.prints(NEW, other))
        self.assertEqual((code, answer["error"]), (409, "The list already has an API key named OPENAI_API_KEY, and it "
                                                        "takes no second key of that name."), answer)
        self.assertEqual((self.commits(), sorted(self.committed()["logins"])), (before, [LOGIN, KEY]))
        self.assertFalse(hub.secret_hit("the key is " + other))         # nothing was registered for it
        self.assertEqual(self.add(login=NEW, title="A second title", kind="api_key", env="OPENAI_API_KEY")[0], 409)
        # another name, and a login with that title, are no second key
        self.assertEqual(self.add(login=NEW, title="OPENAI_ORG_KEY", kind="api_key", env="OPENAI_ORG_KEY")[0], 200)
        login = "bws://41111111-2222-4333-8444-55555555555b"
        self.assertEqual(self.add(login=login, title="OPENAI_API_KEY", kind="login")[0], 200)
        # The key that is there is saved again under its own reference: the hub step of a replace of its value. It
        # adds the fingerprints of the new value and leaves the entry, so nothing is committed.
        commits = self.commits()
        code, receipt = self.add(login=KEY, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY",
                                 fingerprints=self.prints(KEY, other))
        self.assertEqual((code, receipt["stored"], receipt["changed"], self.commits()), (200, 1, False, commits), receipt)
        self.assertTrue(hub.secret_hit("the key is " + other))
        # The owner saves the first value again: its fingerprint is the newest one of the reference now, with no
        # second row of it, because an intake gives the central vault only the newest of each kind.
        newest = lambda: hub.q1("SELECT hash FROM secrets WHERE label=? ORDER BY id DESC",
                                (hub.fingerprint_label(KEY, "password"),))["hash"]
        self.assertEqual(newest(), self.prints(KEY, other)[0]["hash"])
        code, receipt = self.add(login=KEY, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY",
                                 fingerprints=self.prints(KEY))
        self.assertEqual((code, receipt["stored"], receipt["known"], receipt["changed"]), (200, 1, 0, False), receipt)
        code, receipt = self.add(login=KEY, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY",
                                 fingerprints=self.prints(KEY, other))
        self.assertEqual((code, receipt["stored"], receipt["known"], newest()),
                         (200, 0, 1, self.prints(KEY, other)[0]["hash"]), receipt)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM secrets WHERE label=?",
                                (hub.fingerprint_label(KEY, "password"),))["n"], 2)
        # a key cannot take the name of another one either
        code, answer = self.add(login=NEW, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY")
        self.assertEqual(code, 409, answer)
        # A list from before has two keys of one name. No write fails that leaves them as they are: the same step
        # again for either one, a new title, a grant; and validate_team takes the file.
        fourth = "bws://61111111-2222-4333-8444-55555555555b"
        with patch.object(hub, "key_named", lambda team, name, but=None: []):
            self.assertEqual(self.add(login=fourth, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY")[0], 200)
        self.assertEqual(hub.key_named(hub.TEAM, "OPENAI_API_KEY"), sorted([KEY, fourth]))
        self.assertEqual(hub.key_named(hub.TEAM, "OPENAI_API_KEY", KEY), [fourth])
        self.assertIsNone(hub.team_problem(json.loads(json.dumps(hub.TEAM))))
        for ref in (KEY, fourth):
            code, receipt = self.add(login=ref, title="OPENAI_API_KEY", kind="api_key", env="OPENAI_API_KEY",
                                     fingerprints=self.prints(ref, "sk-test-Th1rd-V4lue-2026"))
            self.assertEqual((code, receipt["changed"]), (200, False), receipt)
        code, _ = self.request("/ui/team/logins", dict(request_id=str(uuid.uuid4()), db="test-generation",
                                                       base_sha256=self.team()["sha256"], login=fourth, title="OpenAI old"))
        self.assertEqual(code, 200)
        self.assertEqual(self.grant(fourth, "alpha", "use")[0], 200)
        self.assertEqual(self.grant(KEY, "alpha", "read")[0], 200)
        # and a third one of that name is refused as the second one is
        self.assertEqual(self.add(login="bws://71111111-2222-4333-8444-55555555555b", title="OPENAI_API_KEY",
                                  kind="api_key", env="OPENAI_API_KEY")[0], 409)

    def test_one_agent_never_reads_two_keys_of_one_variable_name(self):
        """The guard of 13 November 2026: a vault that gets one variable name two times refuses the whole read, so
        the agent's sessions start with none of its keys. The hub refuses the grant that would make that state, in
        words for the row that shows the grant, and it commits nothing."""
        self.second_key()
        self.assertEqual(self.grant(KEY, "alpha", "read")[0], 200)
        before = self.commits()
        code, answer = self.grant(NEW, "alpha", "read")
        self.assertEqual((code, answer["error"]), (409, "This agent already reads another key named OPENAI_API_KEY. A "
                                                        "session has one value for one name. Take the other key back "
                                                        "from this agent first."), answer)
        self.assertEqual((self.commits(), self.committed()["agents"]["alpha"]["secrets"]), (before, {KEY: "read"}))
        self.assertEqual(hub.read_secrets("alpha"), [(KEY, "OPENAI_API_KEY")])
        # the manager's grant goes the same way (grant_access calls save_grant)
        with hub.LOCK, self.assertRaises(hub.Refusal) as refused:
            hub.save_grant({"login": NEW, "agent": "alpha", "grant": "read"}, by="manager")
        self.assertEqual(refused.exception.status, 409)
        # the key is another agent's to read, and this agent can use it: neither puts two values under one name
        self.assertEqual(self.grant(NEW, "beta", "read")[0], 200)
        self.assertEqual(self.grant(NEW, "alpha", "use")[0], 200)
        self.assertEqual(self.vault_call("alpha", "read", {})[1]["secrets"][0]["login"], KEY)
        # use to read is the same grant: refused, and the use stays
        self.assertEqual(self.grant(NEW, "alpha", "read")[0], 409)
        self.assertEqual(self.committed()["agents"]["alpha"]["secrets"], {KEY: "read", NEW: "use"})
        # after the take-back of the first key, the agent reads the second one
        self.assertEqual(self.grant(KEY, "alpha", None)[0], 200)
        self.assertEqual(self.grant(NEW, "alpha", "read")[0], 200)
        self.assertEqual(hub.read_secrets("alpha"), [(NEW, "OPENAI_API_KEY")])
        self.assertEqual(self.grant(KEY, "alpha", "read")[0], 409)          # and now the first one is the second
        # a key that an agent only uses is no value of its sessions: it reads the other key of that name
        self.assertEqual(self.grant(NEW, "lone", "use")[0], 200)
        self.assertEqual(self.grant(KEY, "lone", "read")[0], 200)
        self.assertEqual(hub.read_secrets("lone"), [(KEY, "OPENAI_API_KEY")])

    def test_a_read_names_no_variable_two_times(self):
        """A team.json that no owner write made can give one agent two read keys of one name (the hub starts on such
        a file and says the rule). The hub's answer to the vault then leaves both out and names the agent's other
        keys, so one fault does not cost the agent each of its keys."""
        self.second_key()
        other = "bws://51111111-2222-4333-8444-55555555555b"
        self.assertEqual(self.add(login=other, title="GITHUB_PAT", kind="api_key", env="GITHUB_PAT")[0], 200)
        team = json.loads(json.dumps(hub.TEAM))
        team["agents"]["alpha"]["secrets"] = {KEY: "read", NEW: "read", other: "read"}
        self.assertIn("Agent alpha has two keys named OPENAI_API_KEY", hub.team_problem(team))
        with patch.object(hub, "TEAM", team):
            self.assertEqual(hub.read_twice(team, "alpha", KEY), [NEW])
            self.assertEqual(hub.read_twice(team, "alpha", other), [])
            code, answer = self.vault_call("alpha", "read", {})
        self.assertEqual((code, [x["env"] for x in answer["secrets"]]), (200, ["GITHUB_PAT"]), answer)
        said = [r["what"] for r in hub.q("SELECT what FROM log WHERE agent='alpha' AND what LIKE 'REFUSED the keys%'")]
        self.assertEqual(len(said), 1, said)
        self.assertIn("OPENAI_API_KEY", said[0])


if __name__ == "__main__":
    unittest.main()
