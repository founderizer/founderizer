# hub/github.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds GitHub repositories
# and tools.

import base64, contextlib, datetime, hashlib, http.client, ipaddress, json, lifecycle, mcp, os, re, refusal_words
import releases, secrets, sqlite3, subprocess, threading, time, unicodedata, urllib.error, urllib.parse, urllib.request


# ---------------------------------------------------------------- GitHub repositories and tools (owner feature integrations)

GITHUB_API = "https://api.github.com"
# The most repositories that one agent holds (validate_team): GitHub makes one App installation token for at most 500,
# and a session gets one token for each owner and level. It was 32, then 64 (2 November 2026), while each task start
# fetched every repository; since 9 November 2026 a start fetches only what the task has used (fleet.held_repos).
REPOS_MOST = 500
# The hub's GitHub App, on the hub machine only: a mode-600 file of the hub user with the line app_id=<App ID> and
# then the App's private key as GitHub gave it (openssl reads the key and skips the line before it). Never in git.
GITHUB_APP = os.path.expanduser("~/.fleet/github-app.pem")
# The App permissions of each level (REPO_ACCESS). deploy is write and the two that a deployment needs: workflows,
# without which GitHub refuses any push that touches .github/workflows (actions: write does not cover it), and
# actions, to start a run and read it. The owner's App must carry both and the installation must have accepted them,
# which is what DEPLOY_APP_NOTE says wherever a deploy token is refused. A read or write token also reads the runs
# where the installation holds Actions, and a token of each level gets issues where the installation holds Issues:
# read at read, write at write and deploy (github_permissions).
GITHUB_ACCESS = {"read": {"contents": "read", "pull_requests": "read", "metadata": "read"},
                 "write": {"contents": "write", "pull_requests": "write", "metadata": "read"},
                 "deploy": {"contents": "write", "pull_requests": "write", "metadata": "read",
                            "workflows": "write", "actions": "write"}}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, never a second request: the App's JWT never goes to another place."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


GITHUB_OPENER = urllib.request.build_opener(NoRedirect)


class GitHubError(Exception):
    """GitHub access that the hub cannot give now. The message is safe to show: it never holds a key or a token.
    status: GitHub's HTTP status, when GitHub answered."""
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


# The App's own private key, as GitHub downloads it: one PEM block of a private key and nothing else. A public key, a
# certificate, a key with a passphrase (openssl would ask for it) and anything with a line of its own in front are all
# refused by this, before the key is ever written beside the live one.
GITHUB_KEY = re.compile(r"-----BEGIN RSA PRIVATE KEY-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END RSA PRIVATE KEY-----"
                        r"|-----BEGIN PRIVATE KEY-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END PRIVATE KEY-----")
GITHUB_APP_ID = re.compile(r"[1-9][0-9]{0,11}")
GITHUB_APP_OPENED = {"last": None}


def openssl_sign_pem(pem, data):
    """Sign `data` with `pem` through an anonymous pipe, so no private key byte ever touches a temporary file."""
    key_r, key_w = os.pipe()
    started = False
    try:
        def feed():
            try:
                view = memoryview(pem.encode("utf-8") if isinstance(pem, str) else pem)
                while view:
                    wrote = os.write(key_w, view)
                    if wrote <= 0:
                        break
                    view = view[wrote:]
            except OSError:
                pass
            finally:
                with contextlib.suppress(OSError):
                    os.close(key_w)
        writer = threading.Thread(target=feed, daemon=True)
        writer.start()
        started = True
        fd_path = f"/proc/self/fd/{key_r}" if os.path.isdir("/proc/self/fd") else f"/dev/fd/{key_r}"
        try:
            r = subprocess.run(["openssl", "dgst", "-sha256", "-sign", fd_path, "-passin", "pass:"], input=data,
                               pass_fds=(key_r,), capture_output=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            r = None
        with contextlib.suppress(OSError):
            os.close(key_r)
        key_r = None
        writer.join(2)
    finally:
        if not started:
            with contextlib.suppress(OSError):
                os.close(key_w)
        if key_r is not None:
            with contextlib.suppress(OSError):
                os.close(key_r)
    return r


def github_app_read(path=None):
    """((App ID, private key PEM), form) of the hub's GitHub App file, or (None, None) before the owner put it in place.
    Opened without following a link or waiting (owner_file_bytes): a sealed file (R03) opens with its key (sealed_read),
    and a plain file from before is read as it is until startup or the next write seals it."""
    path = path or CFG.get("github_app") or GITHUB_APP
    raw, fault = owner_file_bytes(path)
    if raw is None and fault is None:
        return None, None
    if fault == "mode":
        raise GitHubError("the GitHub App file of the hub must be a regular file of the hub user with mode 600")
    if fault is not None:
        raise GitHubError("the GitHub App file of the hub cannot be read now")
    last = GITHUB_APP_OPENED["last"]
    if last is not None and last[0] == path and last[1] == raw:
        return last[2], "sealed"
    if raw.lstrip().startswith(b"{"):
        data, problem, _ = sealed_read(path, "github-app.pem", retry_lost=True)
        if problem:
            raise GitHubError(f"the GitHub App file of the hub cannot be read: {problem}")
        app_id = data.get("app_id") if isinstance(data, dict) else None
        key = data.get("key") if isinstance(data, dict) else None
        if not (isinstance(app_id, str) and GITHUB_APP_ID.fullmatch(app_id) and isinstance(key, str) and key.strip()):
            raise GitHubError("the GitHub App file of the hub cannot be read")
        pair = (app_id, key.strip())
        GITHUB_APP_OPENED["last"] = (path, raw, pair)
        return pair, "sealed"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise GitHubError("the GitHub App file of the hub cannot be read") from None
    first, _, rest = text.partition("\n")
    found = re.fullmatch(r"app_id=([1-9][0-9]{0,11})", first.strip())
    if not found:
        raise GitHubError("the first line of the GitHub App file of the hub must be app_id=<App ID>")
    return (found.group(1), rest.strip()), "plain"


def github_app_seal_plain(path=None):
    """At the hub's start (google_start): a plain GitHub App file from before R03 is written again sealed."""
    path = path or CFG.get("github_app") or GITHUB_APP
    try:
        got, form = github_app_read(path)
    except GitHubError:
        return None
    if not got or form != "plain" or not got[1]:
        return None
    try:
        sealed_write(path, "github-app.pem", {"app_id": got[0], "key": got[1]}, part=False, prefix=".github-app.")
        GITHUB_APP_OPENED["last"] = None
    except OSError as e:
        log("hub", f"could not seal the GitHub App file: {e.strerror or e}")
        return False
    holder = "central vault" if GOOGLE_OPENED["vault"] is not None else "hub"
    log("hub", f"sealed the GitHub App file with the {holder}'s key")
    return True


def github_app_file(app_id, key):
    """POST /ui/github-app: write the hub's GitHub App file sealed (atrest.py, AAD github-app.pem), mode 600, in
    `~/.fleet`, after proving through an anonymous pipe that openssl signs with the key."""
    path = CFG.get("github_app") or GITHUB_APP
    replaced = os.path.exists(path)
    r = openssl_sign_pem(f"{key}\n", b"fleet-github-app")
    if not r or r.returncode != 0 or not r.stdout:
        raise Refusal(400, "openssl cannot sign with that key, so it is not the App's private key. Paste the "
                           "whole .pem file that GitHub downloaded, from BEGIN to END.")
    unready = google_key_ready()
    if unready:
        raise google_file_refusal(unready)
    try:
        sealed_write(path, "github-app.pem", {"app_id": app_id, "key": key}, part=False, prefix=".github-app.")
    except GoogleKeyError:
        raise google_file_refusal(refusal_words.words("google_file_key")) from None
    GITHUB_APP_OPENED["last"] = None
    log("owner", f"saved the GitHub App {app_id}" + (" in place of the earlier one" if replaced else ""))
    return {"app": True, "app_id": app_id, "replaced": replaced}


def github_app_remove():
    """The same route with delete: true. The hub then mints no token at all, and every agent keeps its repositories
    in team.json until the owner puts an App back."""
    path = CFG.get("github_app") or GITHUB_APP
    gone = remove_secret_file(path)
    GITHUB_APP_OPENED["last"] = None
    log("owner", "removed the GitHub App of the hub" if gone else "had no GitHub App to remove")
    return {"app": False, "app_id": None, "replaced": gone}


def github_app():
    """(App ID, key file) of the hub's GitHub App, or None before the owner put the file in place."""
    path = CFG.get("github_app") or GITHUB_APP
    got, _form = github_app_read(path)
    return (got[0], path) if got else None


def github_jwt(app_id, path):
    """The App's JSON web token for ten minutes at most (GitHub's limit), signed by openssl with the key file."""
    def part(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
    got, _form = github_app_read(path)
    if not got or not got[1]:
        raise GitHubError("openssl could not sign with the GitHub App key of the hub")
    t0 = int(time.time())
    signed = part(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()) + "." + \
        part(json.dumps({"iat": t0 - 60, "exp": t0 + 540, "iss": int(app_id)}).encode())
    r = openssl_sign_pem(got[1] + "\n", signed.encode())
    if not r or r.returncode != 0 or not r.stdout:
        raise GitHubError("openssl could not sign with the GitHub App key of the hub")
    return signed + "." + part(r.stdout)


GITHUB_UNTIL = threading.local()    # at: the time.monotonic() from which this thread starts no GitHub call (handoff_check)


def github_call(method, path, jwt, body=None):
    if time.monotonic() >= getattr(GITHUB_UNTIL, "at", float("inf")):
        raise GitHubError("no time left to ask GitHub")
    headers = {"Accept": "application/vnd.github+json", "Authorization": "Bearer " + jwt,
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "founderizer-hub"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request((CFG.get("github_api") or GITHUB_API) + path, method=method, headers=headers,
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with GITHUB_OPENER.open(req, timeout=20) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            message = json.loads(e.read() or b"{}").get("message")
        except (ValueError, AttributeError):
            message = None
        raise GitHubError(f"GitHub answered {e.code}" + (f": {str(message)[:200]}" if message else ""), e.code) from None
    except (urllib.error.URLError, OSError, ValueError):
        raise GitHubError("GitHub cannot be reached now") from None


def github_hint(access, step, status, names):
    """What else the agent and its requester read when GitHub refuses one group's token: the one thing to put right.
    A refused token request for deploy is the App's own permissions, which only the owner can add and accept; every
    other refusal is still the installation. So nobody reads a bare GitHub error and looks for the cause."""
    if status not in (403, 404, 422):
        return ""
    if access == "deploy" and step == "token":
        return (f"; {DEPLOY_APP_NOTE}. Until the owner has done that, {', '.join(names)} works at write and not at "
                f"deploy.")
    return f"; the GitHub App must be installed on {', '.join(names)}"


def github_permissions(access, held):
    """The permissions of one token at this access, from an installation that holds `held` (its own permissions, as
    GitHub gives them with the installation): GITHUB_ACCESS of the access, and for read and write also actions: read
    where the installation holds Actions, so that a session reads the runs of GitHub Actions (10 November 2026), and
    issues where the installation holds Issues: read at read, write at write and deploy, so that a session reads the
    issues of its repositories and, from write, opens them and comments on them (12 November 2026), but never more
    than the installation holds; as the door's tokens do (door.token_permissions). GitHub refuses the whole token (422)
    when it asks for a permission that the installation does not hold, so elsewhere the token is exactly
    GITHUB_ACCESS of the access."""
    asked = dict(GITHUB_ACCESS[access])
    held = held if isinstance(held, dict) else {}
    if access in ("read", "write") and held.get("actions") in ("read", "write"):
        asked["actions"] = "read"
    if held.get("issues") in ("read", "write"):
        asked["issues"] = "write" if access != "read" and held["issues"] == "write" else "read"
    return asked


# ---------------------------------------------------------------- who could ever write (B-374)
#
# Every agent that ever held write or deploy on a repository, in the table repo_writers, so that an agent that could
# have pushed a commit is never taken for a neutral reader of it, also after its access, its name or the agent itself
# is gone. Two sources fill it: github_tokens commits a row before any provider makes a token that can write, and
# repo_writers_fill reads the past from the versions of team.json in the configuration's history. The mark
# (REPO_WRITERS_MARK) is the commit up to which that history is in the table, never a plain "complete": a grant that
# an older release made after a rollback comes after the mark, so the next fill finds it. Naming an agent too many is
# safe here and one too few is not, so each doubt adds an agent, or gives no answer (None).
REPO_WRITERS_MARK = "repo_writers_mark"     # kv: {"commit": id, or null for nothing read yet, "db": the records' db_id}
REPO_WRITERS_NONE = json.dumps({"commit": None, "db": None})        # its value of no records, which proves nothing
REPO_WRITERS_RENAME = re.compile(r"Owner renamed agent (\S+) to (\S+)")      # rename_agent's own commit
REPO_WRITERS_BATCH = 200                    # versions of team.json that one git process reads: about 10 MB


class WritersUnread(Exception):
    """Why the hub cannot say now who could ever write to a repository (repo_writers gives None)."""


class WritersNoCommit(WritersUnread):
    """git gave no commit of the configuration, as on a hub whose team.json is in no git repository."""


def repo_writers_said(line):
    """One line of the log for an answer or a token that was not given. A log that refuses it changes no answer."""
    try:
        log("hub", line)
    except Left:
        raise
    except Exception:
        print("hub: " + line, flush=True)


def repo_writers_token(repos, agent):
    """Commit the row of `agent` for each repository of `repos` with write or deploy, before anything can make its
    token (github_tokens). It raises GitHubError, so that no token comes, when no agent is given or the rows cannot be
    committed now; inside an open transaction too, whose rollback would take the row and leave the token."""
    wide = sorted(repo for repo, access in repos.items() if access != "read")
    if not wide:
        return
    cause = None
    try:
        if not isinstance(agent, str) or not agent:
            cause = "no agent is named for it"
        else:
            no_commit_inside()
            with area("quiet"), transaction():
                for repo in wide:
                    repo_writers_add(repo, agent, now(), "token")
    except Left:
        raise
    except Exception as e:
        cause = f"its writer could not be recorded ({type(e).__name__})"
    if cause:
        repo_writers_said(f"no GitHub token with write or deploy for {agent or 'no agent'} on {', '.join(wide)}: {cause}")
        raise GitHubError(f"Founderizer gives no token that can write: {cause}")


def repo_writers_add(repo, agent, since, source):
    """Inside a transaction: the row of one writer, when the table has none of it yet."""
    in_transaction("repo_writers_add")
    DB.execute("INSERT INTO repo_writers(repo, agent, since, source) SELECT ?,?,?,? WHERE NOT EXISTS("
               "SELECT 1 FROM repo_writers WHERE repo=? AND agent=?)", (repo, agent, since, source, repo, agent))


def repo_writers(repo):
    """The name of every agent that ever held write or deploy on `repo`, sorted, each under its name of now or its last
    one; or None when the hub cannot be sure, with a line in the log that names the repository and the cause. It first
    reads the versions of team.json that came after the mark, which takes git: ask it outside LOCK."""
    try:
        repo_writers_fill()
        names = [r["agent"] for r in db_read("SELECT DISTINCT agent FROM repo_writers WHERE repo=? ORDER BY agent",
                                             (repo,))]
        if names:
            return names
        cause = "the records name no agent that held write or deploy on it"
    except Left:
        raise
    except WritersUnread as e:
        cause = str(e)
    except Exception as e:
        cause = f"the records or git could not be read ({type(e).__name__})"
    repo_writers_said(f"who could ever write to {repo} is not known: {cause}")
    return None


def repo_writers_start():
    """The fill of each start of the hub, in a thread of its own (main): it stops no start. A configuration in no git
    repository is nothing to say at each start; repo_writers says it when it is asked."""
    try:
        repo_writers_fill()
    except WritersNoCommit:
        pass
    except WritersUnread as e:
        repo_writers_said(f"who could ever write is not known for any repository: {e}")
    except Exception:
        print_fault()


def repo_writers_fill():
    """Bring the table up to the configuration's commit of now, then move the mark to it, in one transaction. git runs
    outside it. WritersUnread leaves the table and the mark as they were. No lock of its own: a fill that finds the
    mark moved by another one looks again."""
    for _ in range(3):
        head = config_head()
        if head is None:
            raise WritersNoCommit("git gave no commit of the configuration")
        held = kv_get(REPO_WRITERS_MARK)
        mark = repo_writers_mark(held)
        if mark == head:
            return
        found, renames = repo_writers_past(mark, head)
        with area("quiet"), transaction():
            if kv_get(REPO_WRITERS_MARK) != held:
                continue
            for old, new in renames:        # one by hand, or under an older release, left the table as it was
                for row in DB.execute("SELECT repo, since, source FROM repo_writers WHERE agent=?", (old,)).fetchall():
                    repo_writers_add(row["repo"], new, row["since"], row["source"])
            for agent, repos in sorted(found.items()):
                for repo, (since, commit) in sorted(repos.items()):
                    repo_writers_add(repo, agent, since, f"team.json {commit[:12]}")
            kv_set_rows(REPO_WRITERS_MARK, json.dumps({"commit": head, "db": kv_get("db_id")}))
        return
    raise WritersUnread("another fill of the record moved its mark each time")


def repo_writers_mark(held, kv=None):
    """The commit of the mark `held`, None when nothing is read yet; WritersUnread for a mark that proves nothing: of
    other records than these (a restored copy, whose later history may be on another server), or damaged. `kv` reads
    a key of the records: kv_get, or the reader of a copy that no hub runs on yet (copy_begins)."""
    kv = kv or kv_get
    if held is None:
        if kv("restored_at"):
            raise WritersUnread("these records came from a copy, and nothing shows that the history of before it is here")
        return None
    try:
        mark = json.loads(held)
        commit, db = mark["commit"], mark["db"]
    except (ValueError, TypeError, KeyError):
        raise WritersUnread("the mark of the record is damaged") from None
    if commit is not None and not (isinstance(commit, str) and COMMIT_ID.fullmatch(commit)):
        raise WritersUnread("the mark of the record is damaged")
    if db != kv("db_id"):
        raise WritersUnread("these records are a restored copy, and nothing shows that the later history is here")
    return commit


def repo_writers_past(mark, head):
    """({agent: {repository: (since, commit)}}, [(old, new)]) of the versions of team.json after `mark` up to `head`, or
    of all of them: each writer under its name at `head`, and the renames after the mark, by the hub or by hand, in the
    order of their commits: what `old` held before the mark is only in the table. A merge after the mark can bring a
    branch from before an earlier rename, so then the whole history is read again."""
    code, out, _ = git_kit("rev-parse", "--is-shallow-repository")
    if code or out != "false":
        raise WritersUnread("the history of the configuration on this server is cut short (a shallow clone)")
    if mark:
        if git_kit("cat-file", "-e", mark + "^{commit}")[0]:
            raise WritersUnread(f"commit {mark[:12]} of the mark is not in the configuration's history here")
        if git_kit("merge-base", "--is-ancestor", mark, head)[0]:
            raise WritersUnread(f"the configuration does not follow from commit {mark[:12]} of the mark")
    after = commits = repo_writers_versions(f"{mark}..{head}" if mark else head)
    if mark and any(len(parents) > 1 for _, _, parents, _ in after):
        commits = repo_writers_versions(head)
    names = {c[0] for c in commits}.union(*(c[2] for c in commits))
    found, moved = repo_writers_walk(commits, repo_writers_teams(sorted(names)))
    return found, [pair for c in after if mark for pair in moved.get(c[0], ())]


def repo_writers_versions(span):
    """[(commit, time, parents, subject)] of each commit of `span` that changed team.json and each merge, the oldest
    first. --full-history: without it git leaves out a side of a merge whose change the merge did not keep."""
    code, out, _ = git_kit("log", "--no-show-signature", "--full-history", "--topo-order", "--reverse", "--parents",
                           "--format=%H %ct %P%x1f%s.", span, "--", "team.json", timeout=60, errors="surrogateescape")
    if code:
        raise WritersUnread("git could not list the versions of team.json")
    rows = [line.split("\x1f", 1) for line in out.split("\n") if line]
    return [(ids[0], float(ids[1]), ids[2:], subject[:-1]) for ids, subject in ((r[0].split(), r[1]) for r in rows)]


def repo_writers_teams(commits):
    """{commit: {agent: the repositories that it can write to}} from team.json of each commit. A version that git does
    not give, or that is no team, is a WritersUnread; a commit with no team.json has no agent."""
    teams = {}
    for i in range(0, len(commits), REPO_WRITERS_BATCH):
        some = commits[i:i + REPO_WRITERS_BATCH]
        try:
            got = subprocess.run([*GIT_PLAIN, "-C", kit_dir(), "cat-file", "--batch"], capture_output=True, timeout=60,
                                 input="".join(f"{c}:team.json\n" for c in some).encode(), env=git_who_env())
        except (OSError, subprocess.TimeoutExpired):
            raise WritersUnread("git could not read the versions of team.json") from None
        data, at = got.stdout, 0
        for commit in some:
            end = data.find(b"\n", at)
            kind = data[at:end].split()
            if got.returncode or end < 0:
                raise WritersUnread("git could not read the versions of team.json")
            at = end + 1
            if kind[-1] == b"missing":
                if git_kit("ls-tree", commit, "--", "team.json") != (0, "", ""):
                    raise WritersUnread(f"team.json of commit {commit[:12]} is missing")
                teams[commit] = {}
                continue
            size = int(kind[2])
            try:
                agents_then = json.loads(data[at:at + size])["agents"]
                teams[commit] = {name: frozenset(repo for repo, access in (a.get("repos") or {}).items()
                                                 if access != "read") for name, a in agents_then.items()}
            except (ValueError, TypeError, KeyError, AttributeError):
                raise WritersUnread(f"team.json of commit {commit[:12]} cannot be read") from None
            at += size + 1
    return teams


def repo_writers_walk(commits, teams):
    """({agent: {repository: (since, commit)}}, {commit: [(old, new)]}) of `commits`, the oldest first, with the `teams`
    of them and of their parents. Each commit holds what its parents held and what its own team gives. A rename by the
    hub moves what the agent held to the new name, so a later agent of the old name starts with nothing; any other
    commit in which one agent goes and another comes can be a rename by hand, so the new one gets it too. A side of a
    merge that lacks a rename of the other side takes it there."""
    states, renamed, moved, parents_of = {}, {}, {}, set()      # renamed: by the hub; moved: by hand too

    def give(facts, name, more):
        mine = facts[name] = dict(facts.get(name, {}))
        for repo, first in more.items():
            mine[repo] = min(mine.get(repo, first), first)

    for commit, at, parents, subject in commits:
        team, before = teams[commit], [teams[p] for p in parents]
        sides = [states.get(p, ({}, frozenset())) for p in parents]
        known = frozenset().union(*(seen for _, seen in sides))
        parents_of.update(parents)
        held = {}
        for facts, seen in sides:
            facts = dict(facts)
            for rename in [r for r in renamed if r in known and r not in seen]:     # in the order that they were made
                old, new = renamed[rename]
                if old in facts:
                    give(facts, new, facts[old])
                    if old not in team or any(rename in s and old in b for b, (_, s) in zip(before, sides)):
                        del facts[old]      # the merged team's agent of that name, if any, is a later one
            for name, repos in facts.items():
                give(held, name, repos)
        here = set().union(*before)
        gone, came = here - set(team), set(team) - here
        hub_rename = REPO_WRITERS_RENAME.fullmatch(subject)
        if hub_rename and len(parents) == 1 and hub_rename[1] in gone and hub_rename[2] in came:
            old, new = hub_rename.groups()
            give(held, new, held.pop(old, {}))
            renamed[commit] = (old, new)
            moved[commit] = [(old, new)]
            known |= {commit}
            gone, came = gone - {old}, came - {new}
        for new in came if parents else ():
            for old in sorted(gone):
                give(held, new, held.get(old, {}))
                moved.setdefault(commit, []).append((old, new))
        for name, repos in team.items():
            if repos:
                give(held, name, dict.fromkeys(repos, (at, commit)))
        states[commit] = (held, known)
    found = {}
    for commit in states:
        if commit not in parents_of:        # the newest one: git keeps each merge, so all others lead to it
            for name, repos in states[commit][0].items():
                give(found, name, repos)
    return found, moved


def github_tokens(repos, agent=None):
    """([{token, expires_at, access, repos}], [{repos, error}]) for an agent's {owner/name: read | write | deploy}: one
    installation token for each account and access, limited to those repositories and that access. A token lasts
    one hour (GitHub's rule). A group that GitHub refuses is an error; the other groups still get their tokens.

    The highest access comes first, because the session's GH_TOKEN is the first group's (fleet.py integration_env):
    a deploy token does everything a write token does and more, so the most capable one is the one that gh and the
    GitHub tool get, and no repository loses what its own level allows."""
    repo_writers_token(repos, agent)    # before any provider, the door too: no row, no token (B-374)
    if door_conf() is not None:         # DevOps plan C4: a hub with a door asks it, and keeps no key of its own
        return door_github_tokens(agent, repos)
    app = github_app()
    if app is None:
        raise GitHubError("the hub has no GitHub App yet: the owner puts its file in place first")
    jwt, groups, installs, tokens, errors = github_jwt(*app), {}, {}, [], []
    for repo, access in sorted(repos.items()):
        groups.setdefault((repo.split("/")[0], access), []).append(repo)
    for (account, access), names in sorted(groups.items(), key=lambda g: (-REPO_ACCESS.index(g[0][1]), g[0][0])):
        step = "install"
        try:
            if account not in installs:     # one installation for each account that the owner installed the App on
                installs[account] = github_call("GET", f"/repos/{names[0]}/installation", jwt)
            install = installs[account] if isinstance(installs[account], dict) else {}
            if isinstance(install.get("id"), bool) or not isinstance(install.get("id"), int):
                raise GitHubError(f"GitHub gave no installation for {names[0]}")
            step = "token"
            got = github_call("POST", f"/app/installations/{install['id']}/access_tokens", jwt,
                              {"repositories": [n.split("/", 1)[1] for n in names],
                               "permissions": github_permissions(access, install.get("permissions"))})
            if not isinstance(got.get("token"), str) or not GITHUB_TOKEN.fullmatch(got["token"]):
                raise GitHubError("GitHub gave no valid token")
            tokens.append({"token": got["token"], "expires_at": got.get("expires_at"), "access": access, "repos": names})
        except GitHubError as e:
            errors.append({"repos": names, "error": f"{e}{github_hint(access, step, e.status, names)}"})
    return tokens, errors


# ---------------------------------------------------------------- what the opener of the reviews reads
#
# The opener (review_rota_pass, hub/triggers.py) reads one repository: its open pull requests into main and, for each,
# what review_task_fields (hub/tasks.py) takes of the change. ReviewReader is its client, with a token for that one
# repository and for reading alone, so that it can write nothing there. Every read is a GET. What GitHub does not give
# whole is None, never an empty or a cut value: the check then asks two readers, or holds. What it does not answer at
# all is ReviewUnread, which names the piece, and the opener then opens nothing for that change.
REVIEW_READ_PAGES = 30          # pages of 100: GitHub lists at most 3,000 files of a pull request
REVIEW_NO_FILE = "000000"       # the mode of a path where git has no file, as git diff --raw writes it


class ReviewUnread(Exception):
    """A piece of a pull request that GitHub did not give. The message names it and is safe to show."""


class ReviewReader:
    """GitHub's REST API for one repository, by GET alone, with the read token of `agent`, one of the readers: the one
    that its own CI waits use (ci_token, hub/sweeps.py), so a hub whose door holds the App's key has it too."""

    def __init__(self, repo, agent):
        self.repo, self.agent = repo, agent

    def get(self, path):
        for again in (True, False):
            try:
                return github_call("GET", f"/repos/{self.repo}{path}", self.token())
            except GitHubError as e:
                if e.status != 401 or not again:
                    raise
                with CI_TOKENS_LOCK:    # GitHub took the token back before its hour ended: one new one
                    CI_TOKENS.pop((self.agent, self.repo), None)

    def runs(self, commit):
        """The GitHub Actions runs of `commit`, as a CI wait reads them (ci_runs_read, hub/sweeps.py)."""
        kind, runs, _, words = ci_runs_read(self.repo, commit, self.token())
        if kind != "read":
            raise GitHubError(words)
        return runs

    def token(self):
        # github_call looks at this limit itself; the door and the read of the runs do not
        if time.monotonic() >= getattr(GITHUB_UNTIL, "at", float("inf")):
            raise GitHubError("no time left to ask GitHub")
        return ci_token(self.agent, self.repo)


@contextlib.contextmanager
def review_piece(what):
    """Around the read of one piece: a call that failed, or an answer of another shape, is a ReviewUnread of it."""
    try:
        yield
    except GitHubError as e:
        raise ReviewUnread(f"{what} ({e})") from None
    except (AttributeError, KeyError, IndexError, TypeError, ValueError):
        raise ReviewUnread(f"{what} (its answer has another shape)") from None


def review_read_sha(value):
    """`value` when it is a full commit SHA, else ValueError."""
    if not isinstance(value, str) or not REVIEW_HEAD.fullmatch(value):
        raise ValueError("no commit")
    return value


def review_read_open(client):
    """(main's commit, the open pull requests into main, the oldest first), each {"pr", "head", "branch", "fork": its
    branch is in another repository, "text": its title and description, "labels": their names in small letters}."""
    with review_piece("the commit of main"):
        main = review_read_sha(client.get("/git/ref/heads/main")["object"]["sha"])
    found = {}
    with review_piece("the list of the open pull requests"):
        for page in range(1, REVIEW_READ_PAGES + 1):
            rows = client.get(f"/pulls?state=open&base=main&sort=created&direction=asc&per_page=100&page={page}")
            for r in rows:
                head = r["head"]
                found[int(r["number"])] = {
                    "pr": int(r["number"]), "head": review_read_sha(head["sha"]), "branch": str(head["ref"]),
                    "fork": (head["repo"] or {"full_name": ""})["full_name"].lower() != client.repo.lower(),
                    "text": f"{r['title']}\n\n{r['body'] or ''}",
                    "labels": [label["name"].lower() for label in r["labels"]]}
            if len(rows) < 100:
                return main, list(found.values())
    raise ReviewUnread("the list of the open pull requests (it is longer than the hub reads)")


def review_read_gone(client, pr):
    """True when GitHub says that pull request `pr` is closed or goes into another branch than main."""
    with review_piece("its state"):
        got = client.get(f"/pulls/{pr}")
        return got["state"] == "closed" or got["base"]["ref"] != "main"


def review_read_pull(client, main, pull, kept):
    """What the open pull request `pull` (review_read_open) changes on `main`: review_read_range's {"commits", "base",
    "older"} and, once it has a base, review_read_files' {"lines", "files", "changes", "owners"}. A commit never
    changes, so `kept`, the dict of this pull request from one pass to the next, holds the last answer of each with
    the two commits that it is of. A range whose commits GitHub did not give whole is asked for again at each pass."""
    def once(kind, start, read):
        if kept.get(kind, (None,))[0] != (start, pull["head"]):
            kept[kind] = ((start, pull["head"]), read())
        return kept[kind][1]

    if "range" in kept and kept["range"][1]["commits"] is None:
        del kept["range"]
    span = once("range", main, lambda: review_read_range(client, main, pull["head"]))
    if span["base"] is None or span["commits"] is None:
        return dict(span)
    return dict(span, **once("files", span["base"],
                             lambda: review_read_files(client, pull["pr"], span["base"], pull["head"])))


def review_read_checks(client, head):
    """How the GitHub Actions runs of commit `head` stand, a key of REVIEW_ROTA_CHECKS (hub/triggers.py): ci_end's word
    ("completed": each one ended, and none without success), "running" before that, and "none" when it has no run."""
    with review_piece("its checks"):
        runs = client.runs(head)
    return ci_end(runs) or ("running" if runs else "none")


def review_read_range(client, main, head):
    """The commits of `head` that `main` lacks, as review_evidence_check takes them ("commits", None when GitHub gave
    not each of them whole), the one commit where the two meet ("base", as git merge-base --all gives it; None when
    they meet at more than one) and "older", the commits below that base which a commit of the range follows (git
    rev-list --boundary)."""
    commits, base, total, page = [], None, None, 0
    with review_piece("its commits"):
        while total is None or len(commits) < total <= REVIEW_COMMITS_MAX:
            page += 1
            got = client.get(f"/compare/{main}...{head}?per_page=100&page={page}")
            total, base = int(got["total_commits"]), review_read_sha(got["merge_base_commit"]["sha"])
            if not got["commits"]:
                break
            commits += [{"sha": c["sha"], "author": (c["commit"]["author"] or {}).get("email"),
                         "committer": (c["commit"]["committer"] or {}).get("email"),
                         "message": c["commit"]["message"], "parents": [p["sha"] for p in c["parents"]]}
                        for c in got["commits"]]
        held = {c["sha"] for c in commits}
        try:
            review_evidence_check(commits, None)
            whole = len(commits) == len(held) == total
        except ValueError:
            whole = False
        if not whole:
            return {"commits": None, "base": base, "older": None}
        older = sorted({p for c in commits for p in c["parents"]} - held - {base})
        for p in older:
            if client.get(f"/compare/{base}...{p}?per_page=1")["ahead_by"] != 0:
                # A parent that leads out of the range and not below the base. When main has it, main and head meet
                # there too, and which of the two the change is read against would be a guess. When main lacks it, it
                # is a commit of the change that GitHub's list leaves out.
                if client.get(f"/compare/{main}...{p}?per_page=1")["ahead_by"] != 0:
                    return {"commits": None, "base": base, "older": None}
                return {"commits": commits, "base": None, "older": None}
    return {"commits": commits, "base": base, "older": older}


def review_read_files(client, pr, base, head):
    """What pull request `pr` changes between `base` and `head`: "lines" (added and deleted), "files" (every changed
    path, the old one of a rename too), "changes" (as git diff --raw gives them: review_changes_check has their shape)
    and "owners", the whole CODEOWNERS of the base. The paths and modes come from git's own trees of the two commits,
    and which of them is a rename from GitHub's list of the files. "changes" is None unless the trees, that list and
    GitHub's count of the files say the same: a list that was cut looks whole by itself."""
    with review_piece("its size"):
        got = client.get(f"/pulls/{pr}")
        if got["head"]["sha"] != head:
            raise ReviewUnread("its files (it has a new head since the list was read)")
        lines, count = int(got["additions"]) + int(got["deletions"]), int(got["changed_files"])
    listed = []
    with review_piece("the list of its files"):
        for page in range(1, REVIEW_READ_PAGES + 1):
            rows = client.get(f"/pulls/{pr}/files?per_page=100&page={page}")
            for r in rows:
                old = str(r["previous_filename"]) if r["status"] in ("renamed", "copied") else None
                listed.append((str(r["filename"]), old, r["status"]))
            if len(rows) < 100:
                break
    before, after = (review_read_tree(client, sha) for sha in (base, head))
    paths = {p for path, old, _ in listed for p in (path, old) if p}
    if before is None or after is None:
        return {"lines": lines, "files": sorted(paths), "changes": None, "owners": None}
    moved = {p for p in {*before, *after} if before.get(p) != after.get(p)}
    changes = []
    for path, old, status in listed:
        was, is_now = before.get(old or path, (REVIEW_NO_FILE,))[0], after.get(path, (REVIEW_NO_FILE,))[0]
        letter = {"renamed": "R", "copied": "C"}.get(status) or (
            "A" if was == REVIEW_NO_FILE else "D" if is_now == REVIEW_NO_FILE else
            "T" if was[:3] != is_now[:3] else "M")
        changes.append({"path": path, "old": old, "status": letter, "modes": [was, is_now]})
    same = len(listed) == count == len({path for path, _, _ in listed}) and \
        {path for path, _, _ in listed} | {old for _, old, status in listed if status == "renamed"} == moved
    try:
        review_changes_check(changes)
    except ValueError:
        same = False
    return {"lines": lines, "files": sorted(paths | moved), "changes": changes if same else None,
            "owners": review_read_owners(client, before)}


def review_read_tree(client, sha):
    """{path: (mode, object)} of every file of commit `sha`, or None when GitHub cuts the tree."""
    with review_piece(f"the files of commit {sha[:12]}"):
        got = client.get(f"/git/trees/{sha}?recursive=1")
        if got["truncated"] is not False:
            return None
        return {str(e["path"]): (str(e["mode"]), str(e["sha"])) for e in got["tree"] if e["type"] != "tree"}


def review_read_owners(client, tree):
    """The text of the CODEOWNERS that GitHub reads in `tree` (review_read_tree): the first of its three places. Empty
    when there is none, and None when it is no text."""
    at = next((tree[p] for p in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS") if p in tree), None)
    if at is None:
        return ""
    with review_piece("CODEOWNERS"):
        data = base64.b64decode(client.get(f"/git/blobs/{at[1]}")["content"])
    try:
        return data.decode()
    except UnicodeDecodeError:
        return None


# What the hub's GitHub App reaches (owner feature integrations): the repositories of each of its installations, read
# with that installation's own token. A repository grant outside them is marked in GET /ui/team, GET /ui/resources and
# the receipt of POST /ui/team/repos, with the GitHub page where the owner adds it. An App cannot add a repository to
# its own installation: GitHub lets only a person do that. So the hub marks the grant and does not refuse it, and an
# agent's clone no longer fails later with nobody told why (2 November 2026: 32 of 34 new grants were outside the App).
# A reading counts GITHUB_REACH_FRESH seconds, and an older one starts the next in a thread of its own, so no answer
# under LOCK waits for GitHub. A read that failed marks nothing.
GITHUB_REACH_FRESH = 60         # seconds: the owner who added a repository on GitHub sees its mark go within a minute
GITHUB_REACH_WAIT = 4           # seconds that a repository grant waits for a reading, outside LOCK: the app waits 10
GITHUB_REACH_PAGES = 30         # pages of 100 repositories that the hub reads of one installation, at most
GITHUB_LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}")
GITHUB_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,99}")
GITHUB_REACH = {"at": None, "reach": None, "reading": False, "error": None}     # error: of the last reading
GITHUB_REACH_DONE = threading.Condition()


def github_reach_read():
    """What the hub's GitHub App reaches now, from GitHub, every name in lower case: {"pages": {account: the settings
    page of its installation}, "all": {account whose installation has all its repositories}, "repos": {owner/name},
    "install": the page that installs the App on another account}. None while the hub has no App. The pages are built
    here from the account and the installation, never taken from GitHub's answer. A hub that holds no App key and is
    linked to its door takes the door's reading (door_reach_read)."""
    app = github_app()
    if app is None:
        return door_reach_read()
    jwt = github_jwt(*app)
    slug = github_call("GET", "/app", jwt).get("slug")
    installs = github_call("GET", "/app/installations?per_page=100", jwt)
    if not isinstance(installs, list):
        raise GitHubError("GitHub gave no list of the App's installations")
    reach = {"pages": {}, "all": set(), "repos": set(), "many": set(), "actions": set(),
             "install": f"https://github.com/apps/{slug}/installations/new"
             if isinstance(slug, str) and GITHUB_SLUG.fullmatch(slug) else None}
    for one in installs:
        account = one.get("account") or {}
        iid, login = one.get("id"), account.get("login")
        if isinstance(iid, bool) or not isinstance(iid, int) or not isinstance(login, str) or \
                not GITHUB_LOGIN.fullmatch(login):
            continue
        reach["pages"][login.lower()] = (f"https://github.com/organizations/{login}/settings/installations/{iid}"
                                         if account.get("type") == "Organization" else
                                         f"https://github.com/settings/installations/{iid}")
        if one.get("suspended_at"):
            continue        # it reaches nothing until the owner lets it work again, on that same page
        held = one.get("permissions") if isinstance(one.get("permissions"), dict) else {}
        if held.get("actions") in ("read", "write"):
            reach["actions"].add(login.lower())     # its tokens read the runs (github_permissions, readiness_actions)
        if one.get("repository_selection") == "all":
            reach["all"].add(login.lower())
            continue
        token = github_call("POST", f"/app/installations/{iid}/access_tokens", jwt,
                            {"permissions": {"metadata": "read"}}).get("token")
        if not isinstance(token, str) or not GITHUB_TOKEN.fullmatch(token):
            raise GitHubError("GitHub gave no valid token")
        ids = {}
        for page in range(1, GITHUB_REACH_PAGES + 1):
            got = github_call("GET", f"/installation/repositories?per_page=100&page={page}", token)
            rows = [r for r in got.get("repositories") or [] if isinstance(r, dict)]
            names = [r.get("full_name") for r in rows]
            for r in rows:
                full = r.get("full_name")
                if isinstance(full, str):
                    low = full.lower()
                    reach["repos"].add(low)
                    if github_repo_id(r.get("id")):
                        ids[low] = r["id"]
            if len(names) < 100:
                break
        else:
            reach["all"].add(login.lower())     # more than the hub reads: it marks none of this account's
            reach["many"].add(login.lower())    # but the pool reaches only those that it read (github_reaches)
        if ids:
            reach.setdefault("ids", {}).update(ids)
            with GITHUB_REPOS_LOCK:
                GITHUB_REPO_IDS.update(ids)
    return reach


GITHUB_ORG_PAGE = re.compile(r"https://github\.com/organizations/([A-Za-z0-9][A-Za-z0-9-]{0,38})/settings/installations/"
                             r"[0-9]{1,15}")
GITHUB_USER_PAGE = re.compile(r"https://github\.com/settings/installations/[0-9]{1,15}")
GITHUB_INSTALL_PAGE = re.compile(r"https://github\.com/apps/[a-z0-9][a-z0-9-]{0,99}/installations/new")
GITHUB_FULL_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,38}/[a-z0-9._-]{1,100}")


def door_reach_read(conf=None):
    """github_reach_read for a hub linked to its door, which holds the App key (DevOps plan 13, item 4): the door
    reads the App's installations, and the hub keeps a page only in one of GitHub's own forms, so the app's marks open
    GitHub and nothing else. None while the hub has no door. `conf`: the door with the two secrets of a link that the
    hub does not keep yet (door_mint_check)."""
    conf = conf or door_conf()
    if conf is None:
        return None
    status, answer = door_call(conf, "GET", "/github/reach", conf["token"])
    if status != 200 or not isinstance(answer, dict) or not isinstance(answer.get("pages"), dict):
        raise GitHubError("the door gave no reading of what its App reaches")
    pages = {}
    for login, page in answer["pages"].items():
        org = GITHUB_ORG_PAGE.fullmatch(page) if isinstance(page, str) else None
        if isinstance(login, str) and GITHUB_LOGIN.fullmatch(login) and (
                (org and org.group(1).lower() == login.lower()) or (isinstance(page, str) and
                                                                     GITHUB_USER_PAGE.fullmatch(page))):
            pages[login.lower()] = page
    install = answer.get("install")
    out = {"pages": pages,
           "all": {a.lower() for a in answer.get("all") or [] if isinstance(a, str) and GITHUB_LOGIN.fullmatch(a)},
           "repos": {r.lower() for r in answer.get("repos") or [] if isinstance(r, str) and
                     GITHUB_FULL_NAME.fullmatch(r.lower())},
           "install": install if isinstance(install, str) and GITHUB_INSTALL_PAGE.fullmatch(install) else None,
           "owners": {o.lower() for o in answer.get("owners") or [] if isinstance(o, str) and GITHUB_LOGIN.fullmatch(o)},
           "many": {a.lower() for a in answer.get("many") or [] if isinstance(a, str) and GITHUB_LOGIN.fullmatch(a)},
           # M2: the repositories that a GitHub App of their own reaches on the door, which stay the owner's to give
           "own": {r.lower() for r in answer.get("own") or [] if isinstance(r, str) and
                   GITHUB_FULL_NAME.fullmatch(r.lower())}}
    ids = {r.lower(): i for r, i in (answer.get("ids") or {}).items()
           if isinstance(r, str) and GITHUB_FULL_NAME.fullmatch(r.lower()) and github_repo_id(i)} \
        if isinstance(answer.get("ids"), dict) else {}
    own_ids = {i for i in answer.get("own_ids") or [] if github_repo_id(i)} \
        if isinstance(answer.get("own_ids"), list) else set()
    if ids:
        out["ids"] = ids
        with GITHUB_REPOS_LOCK:
            GITHUB_REPO_IDS.update(ids)
    if own_ids:
        out["own_ids"] = own_ids
    if isinstance(answer.get("actions"), list):
        # the accounts whose installation holds Actions, where the door says (readiness_actions)
        out["actions"] = {a.lower() for a in answer["actions"] if isinstance(a, str) and GITHUB_LOGIN.fullmatch(a)}
        # and each repository with a GitHub App of its own on the door: whether that App's installation holds Actions
        own = answer.get("actions_own")
        out["actions_own"] = {r.lower(): v is True for r, v in (own if isinstance(own, dict) else {}).items()
                              if isinstance(r, str) and GITHUB_FULL_NAME.fullmatch(r.lower())}
    return out


# Every repository that the fleet's GitHub Apps reach, for the app's list that gives an agent its repositories (owner
# feature repo_picker; the owner, 9 November 2026: "ok yes" to that list). Unlike the reading above, it names the
# repositories of an installation that has all its account's repositories too. Only in the hub's memory.
GITHUB_REPOS = {"at": 0.0, "list": None, "failed": 0.0, "reading": None, "part": None, "again": 0.0, "told": None}
GITHUB_REPO_IDS = {}            # {owner/name in lower case: GitHub repository id}, under GITHUB_REPOS_LOCK
GITHUB_REPOS_LOCK = threading.Lock()


def github_repos_read():
    """({account: {"name": the account as GitHub writes it, "repos": [owner/name in lower case]}}, problems): the
    repositories of every installation of the hub's own App and of the door's Apps, archived ones and suspended
    installations left out. A source that cannot be read is a problem, and the other still counts. The product's own
    repositories are left out too, which no grant gives (vendor_repo_check). An account that has only those is kept
    with no repositories and "product": the app's list leaves it out (ui_github_repos), and github_repo_known reads it
    as an account read whole, where a name does not exist (the owner's card N-327)."""
    import door_targets
    found, problems, ids = {}, [], {}

    def keep(login, name, repos, whole=False):
        mine = {r for r in repos if REPO_NAME.fullmatch(r) and r.split("/")[0] == login.lower()}
        own = {r for r in mine if not door_targets.vendor(r)}
        entry = found.setdefault(login.lower(), {"name": name, "repos": set(), "product": True})
        entry["repos"] |= own
        entry["whole"] = entry.get("whole", False) or whole is True
        if own or not mine:
            entry.pop("product", None)
    app = github_app()
    installs, jwt = [], None
    if app is not None:
        try:
            jwt = github_jwt(*app)
            installs = github_call("GET", "/app/installations?per_page=100", jwt)
            if not isinstance(installs, list):
                raise GitHubError("GitHub gave no list of the App's installations")
        except GitHubError as e:
            problems.append(str(e))
            installs = []
    for one in installs:
        account = (one.get("account") or {}) if isinstance(one, dict) else {}
        iid, login = one.get("id") if isinstance(one, dict) else None, account.get("login")
        if isinstance(iid, bool) or not isinstance(iid, int) or not isinstance(login, str) or \
                not GITHUB_LOGIN.fullmatch(login) or one.get("suspended_at"):
            continue
        try:        # one installation that fails stops no other (github_repo_known reads the accounts read whole)
            token = github_call("POST", f"/app/installations/{iid}/access_tokens", jwt,
                                {"permissions": {"metadata": "read"}}).get("token")
            if not isinstance(token, str) or not GITHUB_TOKEN.fullmatch(token):
                raise GitHubError("GitHub gave no valid token")
            repos = set()
            for page in range(1, GITHUB_REACH_PAGES + 1):
                rows = github_call("GET", f"/installation/repositories?per_page=100&page={page}",
                                   token).get("repositories")
                if not isinstance(rows, list):      # no short list: a name after it would read as one that is not
                    raise GitHubError(f"GitHub gave no list of the repositories of {login}")    # there
                rows = [r for r in rows if isinstance(r, dict)]
                for r in rows:
                    if isinstance(r.get("full_name"), str) and not r.get("archived"):
                        low = r["full_name"].lower()
                        repos.add(low)
                        if github_repo_id(r.get("id")):
                            ids[low] = r["id"]
                if len(rows) < 100:
                    break
            else:
                raise GitHubError(f"{login} has more repositories than the hub reads")
        except GitHubError as e:
            problems.append(str(e))
            continue
        keep(login, login, repos, one.get("repository_selection") == "all")
    conf = door_conf()
    if conf is not None:
        status, answer = door_call(conf, "GET", "/github/repos", conf["token"])
        if status == 200 and isinstance(answer, dict) and isinstance(answer.get("accounts"), dict):
            for login, entry in answer["accounts"].items():
                if isinstance(login, str) and GITHUB_LOGIN.fullmatch(login) and isinstance(entry, dict):
                    name = entry.get("name")
                    keep(login, name if isinstance(name, str) and name.lower() == login.lower() else login,
                         {r.lower() for r in entry.get("repos") or [] if isinstance(r, str)}, entry.get("whole"))
            if isinstance(answer.get("ids"), dict):
                for r, i in answer["ids"].items():
                    if isinstance(r, str) and GITHUB_FULL_NAME.fullmatch(r.lower()) and github_repo_id(i):
                        ids[r.lower()] = i
        else:
            problems.append("the door's code does not list repositories yet" if status == 404 else
                            "the door gave no list of repositories" + (f": {answer['error']}" if isinstance(answer, dict)
                                                                      and isinstance(answer.get("error"), str) else ""))
    if ids:
        with GITHUB_REPOS_LOCK:
            GITHUB_REPO_IDS.update(ids)
    return {a: dict({"name": e["name"], "repos": sorted(e["repos"]), "whole": e.get("whole", False)},
                    **({"product": True} if e.get("product") else {}))
            for a, e in sorted(found.items())}, problems


def github_repo_list(again=False):
    """(the newest github_repos_read, its problem in words or None): a reading counts GITHUB_REACH_FRESH seconds, so
    the list opens at once the second time, unless again. Never under LOCK: it calls GitHub and the door. A reading
    with a problem is read again next time, and its accounts are kept apart (GITHUB_REPOS "part"), for
    github_repo_known: a problem in one source does not stop the list of an account that a source read whole."""
    with GITHUB_REPOS_LOCK:
        if not again and GITHUB_REPOS["list"] is not None and now() - GITHUB_REPOS["at"] < GITHUB_REACH_FRESH:
            return GITHUB_REPOS["list"], None
    try:
        found, problems = github_repos_read()
    except (OSError, ValueError, GitHubError) as e:
        found, problems = {}, [str(e)[:300] or "GitHub did not answer"]
    if problems:
        problem = "; ".join(problems)[:300]
        with GITHUB_REPOS_LOCK:
            GITHUB_REPOS["part"] = {"at": now(), "list": found, "problem": problem}
        return found, problem
    if not found and github_app() is None and door_conf() is None:
        return {}, "Founderizer holds no GitHub App yet."
    with GITHUB_REPOS_LOCK:
        GITHUB_REPOS.update(at=now(), list=found, part=None)
    return found, None


# The line of an account that no App of the door reaches comes again on a count of the hub's readings of what the App
# reaches (GITHUB_REACH "at"): at most one each GITHUB_REACH_FRESH, and only while a read of the hub asks for one, so
# the first line again comes after about an hour of them at the least, and the gap stops growing at about 7 days.
GITHUB_ASK_START = 3600 // GITHUB_REACH_FRESH       # 60 readings
GITHUB_ASK_MOST = 7 * 86400 // GITHUB_REACH_FRESH   # 10,080 readings


def github_app_asks(reach):
    """DevOps plan 13, item 4 (plan 2.20): an account where agents hold repositories, which no App of the door reaches
    and which owns none of them, needs a GitHub App of its own, because a private App reaches only the account that
    made it. The hub tells the manager of each such account, and the manager raises the one Needs-you item whose
    first option makes it (raise_needs_you github_app). While the account stays so and no such item of it is open, the
    line comes again, quiet, on the count of the hub's readings of what the App reaches (told_again; the design of 28
    November 2026, "told again", row 9): only that item holds it (told_acted kind), as a plain card asks for no App.
    An account that is reached again ends its record, and may be told about again later. Gives the accounts told about
    now for the first time."""
    if not reach or door_conf() is None:
        return []
    made = set(((TEAM.get("door") or {}).get("github_apps") or {}))
    held = {}
    for a in agents().values():
        for repo in a.get("repos") or {}:
            held.setdefault(repo.split("/")[0].lower(), []).append(repo)
    told, writes, again, t0, reading = [], {}, [], now(), GITHUB_REACH["at"]
    with LOCK:
        for owner, repos in sorted(held.items()):
            key = f"github_app_asked:{owner}"
            # M2: an account whose held repositories each have a GitHub App of their own needs no App of the door
            # there (the order's row 6: in the gate's organization only its two Apps are installed)
            own = set(reach.get("own") or ()) | set(repo_apps_kept())
            if owner in reach["pages"] or owner in reach["all"] or owner in reach.get("owners", set()) or \
                    owner in made or all(r.lower() in own for r in repos):
                kv_set(key, None)
                continue
            line = (f"[hub] No GitHub App of the door reaches {owner}, where agents hold {len(repos)} repositories, "
                    f"so they get no token for them. A private App reaches only the account that made it. Raise one "
                    f"Needs-you item with github_app \"{owner}\": its first option, which the owner presses in "
                    f"Founderizer on their Mac, makes the App in {owner} with GitHub's own pages, and its key goes to "
                    f"the door.")
            before = kv_get(key)
            if before and told_record(key, "unreached") is None:
                try:            # a record of before the lines said again holds the time of its tell alone
                    first = float(before)
                except ValueError:
                    first = None
                if first is not None:
                    with area("quiet"), transaction():
                        told_mark(key, "unreached", reading, first, start=GITHUB_ASK_START)
            if told_record(key, "unreached") is not None:
                due = told_again(key, "unreached", reading,
                                 lambda since, owner=owner: told_acted([owner], since, cards=False,
                                                                       kind=("github_app", owner)),
                                 t0, writes, start=GITHUB_ASK_START, most=GITHUB_ASK_MOST)
                if due:
                    again.append(told_line(due, f'github_app "{owner}"', line, t0))
                continue
            with transaction():
                told_mark(key, "unreached", reading, t0, start=GITHUB_ASK_START)
                event_rows([(manager_name(), "say", None, line, None)], t0)
            told.append(owner)
        told_say(writes, again, t0)
    return told


def github_reach(wait=0):
    """The newest reading of what the hub's GitHub App reaches (github_reach_read), or None: before the first, while
    the hub has no App, and after a read that failed. A reading older than GITHUB_REACH_FRESH starts the next one in a
    thread of its own. wait: the seconds to wait for it, which only a caller outside LOCK may give."""
    with GITHUB_REACH_DONE:
        at = GITHUB_REACH["at"]
        if not GITHUB_REACH["reading"] and (at is None or now() - at >= GITHUB_REACH_FRESH):
            GITHUB_REACH["reading"] = True
            threading.Thread(target=github_reach_refresh, name="github-reach", daemon=True).start()
        if wait:
            GITHUB_REACH_DONE.wait_for(lambda: not GITHUB_REACH["reading"], wait)
        return GITHUB_REACH["reach"]


def github_reach_refresh():
    reach, error = None, None
    try:
        reach = github_reach_read()
    except (GitHubError, AttributeError, TypeError) as e:
        # GitHub did not answer, or gave an answer of another shape: no reading, so no mark. Its error stays for
        # github_repo_known, which names it, and the hub's log says it once for each reading that fails
        error = clip(str(e) or type(e).__name__, 200)
    finally:
        with GITHUB_REACH_DONE:
            GITHUB_REACH.update(at=now(), reach=reach, reading=False, error=error)
            GITHUB_REACH_DONE.notify_all()
    if error:       # after the end is signalled: log() takes LOCK, which a caller that waits for this read can hold
        log("hub", f"the reading of what the GitHub App reaches failed: {error}")
    if reach:
        with LOCK:
            if reach.get("own_ids") and door_conf() is not None:
                repo_apps_keep(repo_ids=reach["own_ids"])
            github_app_asks(reach)


def github_reaches(repo):
    """Whether the newest reading of what the fleet's GitHub App reaches (github_reach, with no wait) names this
    repository: by its name, or by its account, whose installation has all of that account's repositories, when the
    hub's list of the last minute names it (not one of an account with more repositories than the hub reads, "many":
    only those that it read). The owner
    gave the fleet that reach on GitHub's own page, so the pool default covers such a repository as one that the
    fleet holds (the owner's card N-327 of 26 November 2026: a repository that the App reaches and no agent holds
    still went to the owner). False with no reading: then the owner gives it, as before."""
    reach = github_reach()
    if not reach or not isinstance(repo, str) or "/" not in repo:
        return False
    account = repo.split("/")[0].lower()
    if repo.lower() in reach["repos"]:
        return True
    if account not in reach["all"] or account in (reach.get("many") or ()):
        return False
    # an account whose installation has all of its repositories names none in the reading, so only the hub's list
    # of the last minute (github_repo_list) says that this one exists: an invented name would get the agent's read
    # tokens of that account refused at GitHub (the coordinator's validator, P1). No list then: not held
    return github_listed(repo) is True


def github_listed(repo):
    """Whether the hub's list of the last minute (github_repo_list) names this repository: True or False, or None with
    no fresh list. It reads memory only, so LOCK may be held."""
    with GITHUB_REPOS_LOCK:
        listed = GITHUB_REPOS["list"] if now() - GITHUB_REPOS["at"] < GITHUB_REACH_FRESH else None
    if listed is None:
        return None
    return repo.lower() in ((listed.get(repo.split("/")[0].lower()) or {}).get("repos") or ())


def github_repo_list_ahead(wait=None, again=False):
    """Before a lock: the hub's list of the last minute (github_repo_list), read in a thread of its own that this call
    waits for at most GITHUB_REACH_WAIT seconds, and that keeps the list when it comes later. One read runs at a time.
    A read that failed is not tried again for GITHUB_REACH_FRESH seconds, so an outage of GitHub or of the door costs
    one read a minute, and a press waits no longer than the app does (the coordinator's validator and the Door area's
    S5); github_repo_known reads such a failure as "failed", not as a read to come. again: read a list of the last
    minute again (github_repo_ahead)."""
    with GITHUB_REPOS_LOCK:
        if not again and GITHUB_REPOS["list"] is not None and now() - GITHUB_REPOS["at"] < GITHUB_REACH_FRESH:
            return
        done = GITHUB_REPOS.get("reading")
        if done is None:
            if now() - (GITHUB_REPOS.get("failed") or 0.0) < GITHUB_REACH_FRESH:
                return
            done = GITHUB_REPOS["reading"] = threading.Event()
            threading.Thread(target=github_repo_list_refresh, args=(done, again), name="github-repos",
                             daemon=True).start()
    done.wait(GITHUB_REACH_WAIT if wait is None else wait)


def github_repo_list_refresh(done, again=False):
    """github_repo_list_ahead's thread: one read, and its failure kept for a minute."""
    problem = "the read stopped"
    try:
        problem = (github_repo_list(again=True) if again else github_repo_list())[1]
    except Exception as e:      # a failure of any kind is a failed read: the next one comes after a minute
        problem = f"{type(e).__name__}: {e}"
    finally:
        with GITHUB_REPOS_LOCK:
            GITHUB_REPOS["reading"] = None
            if problem:
                GITHUB_REPOS["failed"] = now()
            tell = bool(problem) and GITHUB_REPOS.get("told") != problem    # once for each new problem
            GITHUB_REPOS["told"] = problem
        done.set()
    if tell:        # after done.set(): log() takes LOCK, which a caller that waits for this read can hold
        log("hub", f"the list of the repositories that the GitHub Apps reach had a problem: {clip(problem, 200)}")


def github_repo_ahead(repo):
    """github_repos_ahead for one repository."""
    github_repos_ahead([repo])


def github_repos_ahead(repos):
    """Before LOCK, for a call that names these repositories (grant_access, raise_needs_you, ask_my_requester, a plan
    of change_team): the App's reading, waiting up to GITHUB_REACH_WAIT for one, and the hub's list too when only the
    list can decide, for a repository that the reading does not name, of an account whose installation has all of its
    repositories (github_reaches, team_repo_refusal), which waits at most GITHUB_REACH_WAIT (github_repo_list_ahead).
    One wait of each for the whole set, so a Give of NEED_GIVE_MOST repositories waits no longer than one of one. A
    saved list that does not hold a name is read again, at most once a minute. A thread that holds LOCK (the tick's
    pass of pressed plans, team_plans_retry) waits for neither: it starts the reads for the next pass and goes on with
    what the hub has (the Needs-you area's validator: else every call and read of the hub stopped for up to 8 s each
    minute while a pressed plan waited)."""
    repos = [r for r in repos if isinstance(r, str) and "/" in r]
    locked = LOCK._is_owned()
    reach = github_reach(0 if locked else GITHUB_REACH_WAIT) if repos else None
    if not reach:
        return
    listed = [r for r in repos if r.lower() not in reach["repos"] and r.split("/")[0].lower() in reach["all"] and
              r.split("/")[0].lower() not in (reach.get("many") or ())]
    if not listed:
        return
    github_repo_list_ahead(0 if locked else None)
    # a saved list that does not hold one is read again, so that a repository made a moment ago counts: at most once
    # a minute, and never after a read that failed (the throttle of github_repo_list_ahead)
    if any(github_listed(r) is False for r in listed):
        with GITHUB_REPOS_LOCK:
            due = now() - (GITHUB_REPOS.get("again") or 0.0) >= GITHUB_REACH_FRESH
            if due:
                GITHUB_REPOS["again"] = now()
        if due:
            github_repo_list_ahead(0 if locked else None, again=True)


def github_unreached(repos):
    """{owner/name: the GitHub page where the owner adds it} of each of these repositories that the hub's GitHub App
    does not reach, from the newest reading (github_reach); {} without one. No page for one of the product's own
    repositories, an old hold or standing of one: adding it to the App would not make it work (vendor_repo_check)."""
    import door_targets
    repos = sorted({r for r in repos if not door_targets.vendor(r)})
    reach = github_reach() if repos else None
    if not reach:
        return {}
    pages = {repo: reach["pages"].get(repo.split("/")[0]) or reach["install"] for repo in repos
             if repo not in reach["repos"] and repo.split("/")[0] not in reach["all"]}
    return {repo: page for repo, page in pages.items() if page}


def github_repo_known(repo):
    """(state, why) of one repository (owner/name in lower case), from the hub's newest readings, which a card's raise
    and a plan read before LOCK (github_repo_ahead), and a press of Give for the App's reading only. state: "reached"
    when they name it in what the GitHub App reaches; "missing" when the App reaches every repository of its account
    (github_reach "all") and the hub's list of them from the last minute (github_listed) does not name it, so it does
    not exist or is archived; "unreached" when a reading from the last minute does not name it and does not reach its
    account whole, where the hub cannot tell whether it exists; "no_app" in a fleet with no GitHub App and no door;
    None while a read that can tell is still to come (no reading yet, a reading older than a minute, a list that is read
    now with no failed one before it); "failed" when the read ended with a fault, which can last (a file of the hub's
    own that it cannot read, a reading or a list that failed, more repositories than the hub reads). why says what the
    hub lacks, in words for the manager. The product's own repositories are not in the list (github_repos_read), so
    each caller refuses them first."""
    owner = repo.split("/")[0]
    try:
        app = github_app()
    except GitHubError:
        return "failed", "it cannot read its GitHub App file now"
    door = door_conf()
    if app is None and door is None:
        if isinstance(TEAM.get("door"), dict) and TEAM["door"].get("address"):
            return "failed", "it cannot read its door's file now"
        return "no_app", None
    reach = github_reach()
    if not reach:
        error = None if GITHUB_REACH["reading"] else GITHUB_REACH.get("error")
        return ("failed", f"its last reading of what its GitHub App reaches failed: {error}") if error else \
            (None, "it has no reading yet of what its GitHub App reaches")
    if repo in reach["repos"]:
        return "reached", None
    if owner in reach["all"]:
        if owner in (reach.get("many") or ()):      # more than the hub reads: never "missing"
            return "failed", f"its GitHub App reaches more repositories of {owner} than it reads"
        listed = github_listed(repo)            # the list of the last minute, read whole
        if listed:
            return "reached", None
        with GITHUB_REPOS_LOCK:
            whole, part, reading = GITHUB_REPOS["list"] or {}, GITHUB_REPOS.get("part"), GITHUB_REPOS.get("reading")
            failed = GITHUB_REPOS.get("failed") or 0.0
        if listed is False and owner in whole:
            return "missing", None          # also in an account that holds only the product's own repositories
        if part:
            # A problem in one source: an account that a source listed, that source read whole. With one source, a name
            # that is not in its list does not exist; with two, the other source can hold more of the account.
            age = now() - part["at"]
            if age < GITHUB_REACH_FRESH and repo in (part["list"].get(owner) or {}).get("repos", ()):
                return "reached", None
            if age < GITHUB_REACH_FRESH and owner in part["list"] and (app is None or door is None):
                return "missing", None
            # a read that failed, also while the next one runs (a door that times out: each read is slower than a
            # call's wait, and none would ever end under LOCK)
            if age < GITHUB_REACH_FRESH or reading is not None and age < 2 * GITHUB_REACH_FRESH:
                return "failed", f"its last list of the repositories of {owner} had a problem: {part['problem']}"
        if now() - failed < GITHUB_REACH_FRESH:     # a read that stopped before it wrote its part
            return "failed", f"its last read of the list of the repositories of {owner} failed"
        return None, f"it has no list from the last minute of the repositories of {owner}, all of which its GitHub " \
                     f"App reaches"
    at = GITHUB_REACH["at"]
    if at is None or now() - at >= GITHUB_REACH_FRESH:
        return None, "its newest reading of what its GitHub App reaches is older than a minute"
    return "unreached", None


def repo_missing_fact(repo):
    """The words that say that this repository does not exist (github_repo_known "missing"), with no full stop."""
    return (f"{repo} does not exist: the fleet's GitHub App reaches each repository of {repo.split('/')[0]}, and "
            f"{repo} is not one of them, or it is archived")


def save_repo_reached(body, _waited):
    """POST /ui/team/repos: save_repo, and in its receipt `unreached`, the page where the owner adds the repository,
    when the hub's GitHub App does not reach it; for a list of repositories, {owner/name: page} of those it does not
    reach. The route waited for a reading first, outside LOCK."""
    many = isinstance(body["repo"], list)
    before = readiness_holders_before(body["repo"] if many else [body["repo"]])
    result = save_repo(body)
    if result.get("changed"):           # route "import" of a project's readiness record (G-19 step 5): its checks
        try:                            # only read, and a fault stays with its record
            readiness_granted(before)
        except Exception:
            print_fault()
    pages = github_unreached(body["repo"] if many else [body["repo"]]) if body.get("access") or body.get("level") else {}
    page = pages if many else pages.get(body["repo"])
    return dict(result, unreached=page) if page else result


# Custom MCP servers (owner feature mcp)
MCP_FILE = os.path.expanduser("~/.fleet/mcp.json")
MCP_PENDING = 900               # seconds that a Connect waits for its finish
MCP_REFRESH = 300               # seconds: an access token with less time left is refreshed first
MCP_TOKEN_ROWS = 4              # the newest rows of one server's token that stay (mcp_fingerprints)
MCP_STALE = refusal_words.words("connect_stale")     # the one sentence of Google's Connect too: one code (rule 8)
MCP_NO_OAUTH = "This MCP server does not use the hub's Connect: its auth is not oauth."
MCP_UNCONNECTED = "The owner has not connected this MCP server yet."
MCP_ENDED = "The access of this MCP server ended. Connect it again."
MCP_PROBE_WAIT = 15             # seconds the hub waits for a machine's answer about a command server's program
MCP_PROBE_STEP = 0.25           # seconds between two looks for that answer
MCP_PROBE_MAX = 8               # machines that one check asks; the rest are named as not asked
MCP_PROBE_WHY = 500             # characters of a machine's reason for a failed install of a package that a check keeps
MCP_PROBE_FEATURE = "mcp_program"       # the helper step that answers it: an older helper reports it not
MCP_PACKAGE_FEATURE = "mcp_packages"    # the helper step that installs a package and answers whether it is in place
MCP_LOOKUP_MOST = 32 << 20      # bytes of a registry's record of one package that the hub reads (POST /ui/mcp/package)
MCP_LOOKUP_WAIT = 20            # seconds for that read
NPM_RECORDS = "https://registry.npmjs.org/"
PYPI_RECORDS = "https://pypi.org/pypi/"
MCP_REGISTRY = "https://registry.modelcontextprotocol.io/v0/servers"     # the official MCP Registry (POST /ui/mcp/find)
MCP_FIND_MOST = 20              # servers that one search answers
MCP_FIND_WORDS = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._@/-]{0,59}")       # what the owner types into Find a server
# The endings of a name of this machine or of a private network: no remote of Find a server has one (the app holds the
# same list), and no locked session loads a server there (lifecycle.mcp_remote): one list
MCP_PRIVATE_HOSTS = lifecycle.LOCAL_NAME_ENDINGS
MCP_RENEW_SOON = 14 * 86400     # seconds before an access that cannot renew ends, when the manager is told
MCP_RENEW_EVERY = 600           # seconds between two looks of mcp_renew_sweep
MCP_DEFINITE_ENDS = ("invalid_grant", "invalid_client", "unauthorized_client")   # a refused refresh that is no outage
MCP_REFUSED_MOST = 3            # new tokens of an app in a row that the app refuses, before its connection counts as ended
MCP_RENEW_TRIES = 3             # renewals of an app in a row that fail, before the next one waits MCP_RENEW_PAUSE seconds
MCP_RENEW_PAUSE = 60
# What the manager reads of an access that ended for good (mcp_end), by why it did
MCP_END_SAYS = {"refused": "ended: the server does not take the saved access any more",
                "permissions": "ended: the app answered a renewal with other permissions than those that the owner "
                               "allowed, and Founderizer does not use that answer"}
# What a connection is of: a change of one of these in team.json ends it (save_mcp)
MCP_BOUND = ("url", "auth", *lifecycle.MCP_APP_MARKS)
# Only in the hub's memory: each server's access token (with the SHA-256 of the refresh token that it came from), the
# problem of each server whose refresh the server refused, the pending Connect, the program checks of
# POST /ui/mcp/check that wait for a machine's answer, the renewals that run now (mcp_shared), the connections that
# ended (mcp_end), what an app refused in a row (mcp_access_refused, mcp_renewed) and the sessions of the proxy
# (mcp_proxy_session). A restart ends them all.
MCP = {"tokens": {}, "problems": {}, "pending": None, "probes": {}, "kinds": {}}
MCP_OPENED = {"last": None}
MCP_LOCK = threading.Lock()


def mcp_read_at(path):
    """(the saved MCP file, problem or None, form): {} before the owner connected a server. Opened without following
    a link or waiting (owner_file_bytes): a sealed file (R03) opens with its key (sealed_read), and a plain file from
    before is read as it is until startup or the next write seals it."""
    raw, fault = owner_file_bytes(path)
    if raw is None and fault is None:
        return {}, None, None
    if fault == "mode":
        return {}, "the MCP file of the hub must be a regular file of the hub user with mode 600", None
    if fault is not None:
        return {}, "the MCP file of the hub cannot be read now", None
    last = MCP_OPENED["last"]
    if last is not None and last[0] == path and last[1] == raw:
        return json.loads(last[2]), None, "sealed"
    data, problem, form = sealed_read(path, "mcp.json", plain_ok=True, retry_lost=True)
    if problem == refusal_words.words("google_file_mode"):
        return {}, "the MCP file of the hub must be a regular file of the hub user with mode 600", None
    if problem:
        return {}, f"the MCP file of the hub cannot be read: {problem}", form
    if not isinstance(data, dict) or not isinstance(data.get("servers", {}), dict):
        return {}, "the MCP file of the hub cannot be read: it is not a JSON object with servers", None
    if form == "sealed":
        MCP_OPENED["last"] = (path, raw, json.dumps(data).encode())
    return data, None, form


def mcp_saved():
    """(the saved MCP file, problem or None): {} before the owner connected a server. It must be a regular file of the
    hub user with mode 600. The hub reads it at each use, so a change needs no restart."""
    return mcp_read_at(CFG.get("mcp_file") or MCP_FILE)[:2]


def mcp_connection(saved, name):
    """The saved connection of one server, or None. A server that gives refresh tokens is kept by its refresh token; a
    server that gives none (an authorization_code server, such as a CRM with a long access token) is kept by that
    access token until it ends."""
    entry = (saved.get("servers") or {}).get(name)
    return entry if isinstance(entry, dict) and entry.get("token_endpoint") and (
        entry.get("refresh_token") or entry.get("access_token")) else None


def mcp_seal_plain(path=None):
    """At the hub's start (google_start): a plain MCP file from before R03 is written again sealed."""
    path = path or CFG.get("mcp_file") or MCP_FILE
    saved, bad, form = mcp_read_at(path)
    if bad or form != "plain":
        return None
    try:
        sealed_write(path, "mcp.json", saved, part=False, prefix=".mcp.", extra={"servers": None})
        MCP_OPENED["last"] = None
    except OSError as e:
        log("hub", f"could not seal the MCP file: {e.strerror or e}")
        return False
    holder = "central vault" if GOOGLE_OPENED["vault"] is not None else "hub"
    log("hub", f"sealed the MCP file with the {holder}'s key")
    return True


def mcp_lost(bad):
    """True strictly when `mcp_saved` refused because the MCP file's sealing key was permanently lost (GOOGLE_LOST),
    never for a transient vault wait (google_file_key), wrong mode or damaged JSON."""
    return bool(bad) and bad == f"the MCP file of the hub cannot be read: {GOOGLE_LOST}"


def mcp_set_aside():
    """An MCP file that its key no longer opens (google_file_lost) goes aside under a name of its own beside it, so
    that a Connect can start a new file."""
    return set_aside(CFG.get("mcp_file") or MCP_FILE, "the MCP file", lambda: MCP_OPENED.update(last=None),
                     "this Connect starts a new one")


def mcp_store(data):
    """Write the MCP file sealed (atrest.py, AAD mcp.json): a temporary file and a rename in its folder (mode 700),
    with mode 600, and any plain inode zeroed."""
    path = CFG.get("mcp_file") or MCP_FILE
    sealed_write(path, "mcp.json", data, part=False, prefix=".mcp.", extra={"servers": None})
    MCP_OPENED["last"] = None


def mcp_fingerprints(name, token, client_secret, rotated=False):
    """At Connect: the salted fingerprints of the token that the hub keeps for this server (its refresh token, or its
    access token when the server gives no refresh token) and of its client secret, as for a Google account, so that
    every text check refuses or masks them."""
    items = []
    for kind, value in ((f"token {name}", token), (f"client-secret {name}", client_secret)):
        if not value or len(value) < 8:
            continue
        salt = fingerprint_salt(fingerprint_label("mcp", kind))
        items.append({"kind": kind, "len": len(value), "hash": hashlib.sha256((salt + value).encode()).hexdigest(),
                      "tag": scan_tag_here(value)})
    with login_change("renewed by the hub" if rotated else "tool connect") as renewed:
        unseen = rotated and token and login_unseen(token)
        if items:
            register_fingerprints("mcp", items)
        if rotated:
            # A server that rotates its refresh token gives a new one at each refresh, and the one before ends then:
            # only the newest MCP_TOKEN_ROWS of the server's token stay, so the logins do not grow with each refresh,
            # and each text is not searched again for every token that the server ever gave. A Connect (no rotation)
            # drops none: the token before may still be valid at the server.
            salt = fingerprint_salt(fingerprint_label("mcp", f"token {name}"))
            q("DELETE FROM secrets WHERE salt=? AND id NOT IN (SELECT id FROM secrets WHERE salt=? ORDER BY id DESC "
              "LIMIT ?)", (salt, salt, MCP_TOKEN_ROWS))
            if unseen:          # the last step: the login mark stays (login_mark_move), and an error before it moves it
                renewed.append((salt, hashlib.sha256((salt + token).encode()).hexdigest(), len(token)))


def mcp_why(e):
    """The server's reason for an McpError, else its text (safe to show: never a token, a secret or a code)."""
    return e.reason or str(e) or "no answer"


def mcp_sign_in(entry):
    """Which sign-in a saved connection is: its generation, a text of chance that its Connect gave it (ui_mcp_finish;
    before that name, sign_in), and its time, which tells apart those from before both. A new refresh token keeps all
    of it. The time alone has whole seconds, and the owner can sign in twice in one."""
    return entry.get("generation") or entry.get("sign_in"), entry.get("connected_at")


def mcp_app(name):
    """The connected app (a name of mcp.APPS) that this server of team.json is, or None for any other server."""
    entry = (TEAM.get("mcp") or {}).get(name)
    app = entry.get("app") if isinstance(entry, dict) else None
    return app if isinstance(app, str) and app in mcp.APPS else None


def mcp_app_fits(name, entry):
    """ValueError unless a new or changed server of team.json that is a connected app (lifecycle.MCP_APP_MARKS) is one
    that this hub serves, at the app's own address: its access never goes to another one."""
    if "app" not in entry:
        return
    app = entry["app"]
    if not tool_read_open() or app not in mcp.APPS or entry.get("url") != mcp.app_url(app):
        raise ValueError(f"the MCP server {name} is no connected app that Founderizer gives to agents, at that app's "
                         f"own address")


def mcp_discover(entry):
    """The endpoints and scopes of a Connect of this server of team.json. An app is asked for its own read permissions
    only, at its one address (mcp.discover_app). validate_team takes an app at no other address, so the last way is only
    for a server of a test: also there, what the server offers never widens what the sign-in asks for."""
    app, renew = entry.get("app"), entry.get("renew") is True
    if app is None:
        return mcp.discover(entry["url"], site=mcp_site())
    if entry["url"] == mcp.app_url(app):
        return mcp.discover_app(app, renew=renew)
    return dict(mcp.discover(entry["url"], site=mcp_site()), scopes=mcp.app_scopes(app, renew),
                grants=["authorization_code"] + (["refresh_token"] if renew else []))


def mcp_mark(name, kept):
    """The mark that mcp_renew_sweep keeps of this saved connection ({"event": "ended" or "soon:<time>"}), or {}: one of
    an earlier connection of the server is none of this one, also when both are of one second. A mark from before the
    generation names the time alone. A read that commits nothing: grant_check reaches here (card_dead), and a
    transaction() may hold it."""
    row = read_row("SELECT v FROM kv WHERE k=?", (f"mcp_renew:{name}",))
    try:
        mark = json.loads((row["v"] if row else None) or "{}")
    except ValueError:
        mark = {}
    if not kept or not isinstance(mark, dict) or mark.get("connected_at") != kept.get("connected_at") or \
            mark.get("generation", kept.get("generation")) != kept.get("generation"):
        return {}
    return mark


def mcp_end(name, sign_in, why="refused"):
    """This sign-in ended for good (`why`, MCP_END_SAYS), which no outage is: mcp_renew_sweep tells the manager once,
    and an app's connection gives no access any more (mcp_held). It is kept with its sign-in, so that it says nothing
    of the next one."""
    with MCP_LOCK:
        MCP.setdefault("ended", {})[name] = (sign_in, why)
        MCP["tokens"].pop(name, None)
        if name not in MCP["problems"]:
            MCP["problems"][name] = MCP_ENDED
    changed()


def mcp_ended(name, kept):
    """Why this saved connection ended for good (mcp_end), or None. After a restart of the hub its mark says it."""
    with MCP_LOCK:
        end = (MCP.get("ended") or {}).get(name)
    if end and end[0] == mcp_sign_in(kept):
        return end[1]
    return "refused" if mcp_mark(name, kept).get("event") == "ended" else None


def mcp_access(name):
    """A fresh access token of one connected server: (token, expires_at). The hub refreshes it when less than
    MCP_REFRESH seconds are left, keeps it in memory only, and never logs it. Refusal: a Refusal with the reason, and
    the problem shows on the owner's page until a Connect or a working refresh.

    One renewal at a time for each sign-in (mcp_shared): two session starts at the same moment sent the same refresh
    token, and a server that rotates its refresh tokens takes the second use of one for a theft and ends the whole
    sign-in. A call waits for a renewal at most as long as one call to the server lasts (mcp.TIMEOUT for the
    connection, mcp.ANSWER for the answer). That is one limit for the whole call, also when the owner signs in anew
    meanwhile and a second renewal follows: the helper waits 90 seconds for its answer."""
    def address():
        return ((TEAM.get("mcp") or {}).get(name) or {}).get("url")
    asked, ends = address(), time.monotonic() + mcp.TIMEOUT + mcp.ANSWER
    access = None
    while not access:
        if not LOCK._is_owned():
            google_vault_ask()
        entry, access = mcp_held(name)
        if not access:
            access = mcp_shared(name, mcp_sign_in(entry), ends)
            # The last look, by each call for itself: the owner can have acted after the renewal kept its access. The
            # loop then gives the access of the sign-in that took the place, or the refusal that there is none
            if mcp_sign_in(mcp_held(name)[0]) != mcp_sign_in(entry):
                access = None
    if address() != asked:      # never an access for the address that the caller knows no more
        raise Refusal(409, MCP_UNCONNECTED)
    return access


def mcp_shared(name, sign_in, ends):
    """The answer of the one renewal of this sign-in (mcp_sign_in) that runs now, or of a new one when none runs: its
    access, its refusal, or None when another connection, or none, took the sign-in's place. A call that meets a
    running renewal sends nothing. It waits until `ends` (time.monotonic), and not at all while its thread holds LOCK:
    each route of the hub would wait with it, and the renewal needs LOCK to keep what it got. So such a call begins no
    renewal either.

    A renewal has a thread of its own. A call that comes to its limit leaves, and the renewal still keeps the new
    refresh token, for the one before works no more. It works for no one agent (TeamLock), so the agent whose call
    began it can leave the fleet meanwhile. No lock is held while the server is asked, so nothing else waits for it: no
    other server's renewal, and none of a sign-in that the owner made meanwhile."""
    none, left = f"the MCP server {name} gave no access now", ends - time.monotonic()
    if LOCK._is_owned() or left <= 0:
        raise Refusal(502, none)
    key = name, sign_in
    with MCP_LOCK:
        renewals = MCP.setdefault("renewals", {})
        running = renewals.get(key)
        if running is None:
            # the renewal's end, and its answer: this refusal until then, also when an error of the hub's own ends it
            running = [threading.Event(), Refusal(502, none)]
            thread = threading.Thread(target=mcp_renewal, args=(renewals, key, running), name="mcp-renewal",
                                      daemon=True)
            try:
                thread.start()
            except RuntimeError:        # the system gives no thread now: nothing was sent, and the next call can begin
                raise Refusal(502, none) from None
            renewals[key] = running     # the thread takes it out under MCP_LOCK, so never before this
    running[0].wait(left)
    got = running[1]
    if isinstance(got, Refusal):
        raise Refusal(got.status, str(got))
    return got


def mcp_renewal(renewals, key, running):
    """The thread of one renewal (mcp_shared): its answer is for each call that waits for it. An error of the hub's own
    ends the wait too, and is a fault of the hub (thread_fault)."""
    try:
        running[1] = mcp_renewed(*key)
    except Refusal as e:
        running[1] = e
    finally:
        with MCP_LOCK:
            renewals.pop(key, None)
        running[0].set()


def mcp_current(name, entry):
    """The access of this saved connection that the hub holds, as (token, expires_at), or None. It asks no server."""
    if not entry.get("refresh_token"):      # the access token is the whole connection
        ends = entry.get("access_expires_at")
        return (entry["access_token"], int(ends)) if isinstance(ends, (int, float)) else None
    print_name = hashlib.sha256(entry["refresh_token"].encode()).hexdigest()
    with MCP_LOCK:
        held = MCP["tokens"].get(name)
    return (held["access_token"], held["expires_at"]) if held and held["refresh_sha256"] == print_name else None


def mcp_held(name):
    """What the hub holds of one server now: (its saved connection, its access as (token, expires_at), or None when a
    renewal must come first). Refusal: there is no connection, or its access ended and nothing can renew it. An app
    whose access ended for good is asked no more, until the owner signs in again."""
    saved, bad = mcp_saved()
    if bad:
        raise Refusal(409, bad)
    entry = mcp_connection(saved, name)
    if not entry:
        raise Refusal(409, MCP_UNCONNECTED)
    access = mcp_current(name, entry)
    fresh = access is not None and access[1] - now() > MCP_REFRESH
    over = mcp_app(name) and mcp_ended(name, entry)
    if over or not fresh and not entry.get("refresh_token"):
        with MCP_LOCK:
            if not (over and MCP["problems"].get(name)):        # what ended it says more
                MCP["problems"][name] = MCP_ENDED
        changed()
        raise Refusal(409, MCP_ENDED)
    return entry, access if fresh else None


def mcp_renewed(name, sign_in):
    """The renewal of one sign-in (mcp_sign_in), in one thread at a time: its new access, or None when another
    connection, or none, took its place. What the hub holds is read again first: a renewal that ended after the caller
    read it has used the refresh token that the caller saw."""
    entry, access = mcp_held(name)
    if mcp_sign_in(entry) != sign_in:
        return None
    if access:
        return access
    app = mcp_app(name)
    if app and mcp_paused(name, sign_in):
        raise Refusal(502, f"the MCP server {name} gave no access now")
    print_name = hashlib.sha256(entry["refresh_token"].encode()).hexdigest()
    try:
        got = mcp.refresh(entry["token_endpoint"], entry["client_id"], entry.get("client_secret"),
                          entry["refresh_token"], resource=entry.get("resource"))
        if app:         # what it gives back is all that the hub keeps and hands on
            got = mcp.app_tokens(app, got, renew=True)
    except mcp.McpError as e:
        with LOCK:      # in one hold, as below: an answer about a sign-in of before never marks the new one
            saved, bad = mcp_saved()
            if not bad and mcp_sign_in(mcp_connection(saved, name) or {}) != sign_in:
                return None             # the server refused a sign-in that the hub keeps no more
            with MCP_LOCK:
                MCP["problems"][name] = str(e) if e.why in ("token_form", "app_permissions") else \
                    f"{mcp_why(e)}. Connect this server again."
                was = MCP.setdefault("failed", {}).get(name)
                MCP["failed"][name] = (sign_in, was[1] + 1 if was and was[0] == sign_in else 1, now())
            if e.why == "app_permissions":
                mcp_end(name, sign_in, "permissions")
            elif e.status in (400, 401, 403) and e.reason in MCP_DEFINITE_ENDS:     # not an outage: the access ended
                mcp_end(name, sign_in)
        changed()
        if e.why == "token_form":       # the hub refused what the server gave, and a new Connect gets the same
            log("owner", f"the MCP server {name} renewed its access with a token of another form")
            raise Refusal(502, mcp.TOKEN_FORM_SAYS) from None
        if e.why == "app_permissions":
            log("owner", f"the MCP server {name} renewed its access with other permissions")
            raise Refusal(502, str(e)) from None
        log("owner", f"the MCP server {name} refused the saved access: {mcp_why(e)}")
        raise Refusal(502, f"the MCP server {name} refused the saved access: {mcp_why(e)}") from None
    google_vault_ask()
    with LOCK:      # the look and what is kept in one hold: no Connect, Disconnect or new address comes between them
        saved, bad = mcp_saved()
        if bad:     # nothing says whose access this is now
            raise Refusal(409, bad)
        if mcp_sign_in(mcp_connection(saved, name) or {}) != sign_in:       # it is of the account that the owner left
            return None
        if got["refresh_token"] != entry["refresh_token"]:      # a server that rotates its refresh token
            servers = dict(saved["servers"])
            servers[name] = dict(servers[name], refresh_token=got["refresh_token"])
            try:
                mcp_store(dict(saved, servers=servers))
            except GoogleKeyError as e:
                log("hub", f"could not keep the rotated refresh token of {name} in the MCP file "
                           f"({e.strerror or type(e).__name__})")
            else:
                mcp_fingerprints(name, got["refresh_token"], "", rotated=True)
                print_name = hashlib.sha256(got["refresh_token"].encode()).hexdigest()
        with MCP_LOCK:
            MCP["tokens"][name] = {"access_token": got["access_token"], "expires_at": got["expires_at"],
                                   "refresh_sha256": print_name}
            for part in ("ended", "failed"):
                MCP.setdefault(part, {}).pop(name, None)
            if MCP["problems"].pop(name, None) is not None:
                changed()
    return got["access_token"], got["expires_at"]


def mcp_paused(name, sign_in):
    """True while the renewal of this sign-in waits: its last MCP_RENEW_TRIES failed, the newest one less than
    MCP_RENEW_PAUSE seconds ago. Each read of an agent asks for the access, and an app that is away gets no loop."""
    with MCP_LOCK:
        was = (MCP.get("failed") or {}).get(name)
    return bool(was) and was[0] == sign_in and was[1] >= MCP_RENEW_TRIES and now() - was[2] < MCP_RENEW_PAUSE


def mcp_access_refused(name, token):
    """The app refused this access token of its connection as a whole (the proxy's `connection_ended`: HTTP 401 or
    403). Only the token that the hub gives now counts: what an app says of an older one says nothing of the new one.
    That token goes, and one renewal follows at once, which is where an app says that the customer removed the
    connection there. A connection that cannot renew has ended, and so has one whose app refuses MCP_REFUSED_MOST new
    tokens with no good answer between them (mcp_access_worked)."""
    if not mcp_app(name):
        return
    with LOCK:          # no Connect, Disconnect or renewal comes between the look and the end
        try:
            entry, access = mcp_held(name)
        except Refusal:
            return
        if access is None or access[0] != token:
            return
        sign_in = mcp_sign_in(entry)
        with MCP_LOCK:
            MCP["tokens"].pop(name, None)
            was = MCP.setdefault("refused", {}).get(name)
            count = was[1] + 1 if was and was[0] == sign_in else 1
            MCP["refused"][name] = (sign_in, count)
        if not entry.get("refresh_token") or count >= MCP_REFUSED_MOST:
            log("owner", f"the app of the MCP server {name} takes its access no more")
            return mcp_end(name, sign_in)
    with contextlib.suppress(Refusal):      # its reason stays on the server's row (mcp_renewed)
        mcp_access(name)


def mcp_access_worked(name, token):
    """The app gave a good answer to this access token of its connection: its refusals of before count no more."""
    with MCP_LOCK:
        held = MCP["tokens"].get(name)
        if held and held["access_token"] == token:
            MCP.setdefault("refused", {}).pop(name, None)


# Read-only grants of a connected app (tool:<name>:read, team_changes.TOOL_READ). An agent's hold is two things, and
# both must stand at each read: its tool_reads of team.json, which is the owner's word, and its name in `readers` of
# the saved connection, which binds that word to this one sign-in. So a Disconnect, a new sign-in, a new address and a
# deleted server take every read grant away in the one write that takes the connection away, and nothing brings one
# back. These two functions read and write only `account`, `generation` and `readers` of a connection: a reader of the
# hub's own with no proxy between can keep the same three fields and use them.


def read_grant(kept, agent):
    """What `agent` may read through this saved connection: {agent, grant, account, generation}, or None. A reader
    compares the generation before it asks the app and again before it gives the answer on."""
    if not isinstance(kept, dict) or agent not in (kept.get("readers") or []) or not all(
            isinstance(kept.get(k), str) and kept[k] for k in ("account", "generation")):
        return None
    return {"agent": agent, "grant": TOOL_READ_LEVEL, "account": kept["account"], "generation": kept["generation"]}


def with_reader(kept, agent, known=()):
    """This saved connection with `agent` among its readers; one that `known` (the agents of the team) has no more
    goes."""
    return dict(kept, readers=sorted({name for name in kept.get("readers") or [] if name in known} | {agent}))


def mcp_reader(agent, name):
    """The read grant of `agent` on the connected app `name`, as it is now: read_grant's fields with provider and
    connection, or None. It asks no server, and it holds no token."""
    held = agents().get(agent) or {}
    app = mcp_app(name)
    if not app or not tool_read_open() or held.get("role") not in ("worker", "lead") or not agent_active(agent) or \
            name not in (held.get("tool_reads") or []):
        return None
    saved, bad = mcp_saved()
    kept = None if bad else mcp_connection(saved, name)
    grant = read_grant(kept, agent)
    if not grant or mcp_ended(name, kept):
        return None
    return dict(grant, provider=app, connection=name)


def mcp_grant_read(agent, name):
    """The owner lets `agent` read this connected app: the agent's tool_reads of team.json says so already
    (tool_read_refusal is its writer's check), and this binds it to the connection that is there now. A later sign-in
    needs a new grant. Its answer is mcp_reader's."""
    if not LOCK._is_owned():
        google_vault_ask()
    with LOCK:          # a Connect's finish, a Disconnect and a rotated token write this file too
        if not tool_read_open() or name not in ((agents().get(agent) or {}).get("tool_reads") or []):
            raise Refusal(409, f"{agent} does not hold {name} at read.")
        saved, bad = mcp_saved()
        if bad:
            raise Refusal(409, bad)
        kept = mcp_connection(saved, name)
        if not kept or not mcp_app(name):
            raise Refusal(409, MCP_UNCONNECTED)
        made = with_reader(kept, agent, agents())
        if mcp_ended(name, kept) or not read_grant(made, agent):    # or a connection from before it was an app
            raise Refusal(409, MCP_ENDED)
        if made != kept:
            try:
                mcp_store(dict(saved, servers=dict(saved["servers"], **{name: made})))
            except GoogleKeyError:
                raise google_file_refusal(refusal_words.words("google_file_key")) from None
        grant = mcp_reader(agent, name)
    if not grant:
        raise Refusal(409, f"{agent} does not hold {name} at read.")
    return grant


def mcp_reader_renamed(old, new):
    """The agent `old` is `new` now, and keeps its read grants under that name. A file that cannot be written keeps the
    old name, which no agent has: the grant is then gone until the owner gives it again."""
    with LOCK:
        saved, bad = mcp_saved()
        servers = dict(saved.get("servers") or {})
        held = [name for name, kept in servers.items() if isinstance(kept, dict) and old in (kept.get("readers") or [])]
        if bad or not held:
            return
        for name in held:
            servers[name] = with_reader(servers[name], new, set(agents()) - {old})
        try:
            mcp_store(dict(saved, servers=servers))
        except OSError:         # GoogleKeyError too
            log("hub", f"the read grants of {new} on {', '.join(sorted(held))} stay with its name of before: give them "
                       f"again")


def mcp_proxy_session(agent):
    """A new session of `agent` for the proxy: a credential of chance, of which the hub keeps the SHA-256 only. It holds
    the read grants that the agent has now, each with its generation, so a connection of later is none of its own. Its
    caller ends it (mcp_proxy_session_end)."""
    credential = secrets.token_urlsafe(32)
    grants = {name: mcp_reader(agent, name) for name in (agents().get(agent) or {}).get("tool_reads") or []}
    with MCP_LOCK:
        MCP.setdefault("sessions", {})[hashlib.sha256(credential.encode()).hexdigest()] = {
            "agent": agent, "generations": {name: grant["generation"] for name, grant in grants.items() if grant}}
    return credential


def mcp_proxy_session_end(session):
    with MCP_LOCK:
        MCP.setdefault("sessions", {}).pop(hashlib.sha256(str(session).encode()).hexdigest(), None)


def mcp_introspect(session, connection, tool=None):
    """The hub's answer to the proxy, which asks before it sends a request to the app and again before it gives the
    answer on (the agreement of hub and proxy, B-303): {"valid": true, agent, grant, provider, account, connection,
    tool, generation, token_sha256}, or {"valid": false} for anything else. A Disconnect tells the proxy here: the
    next question gets no. token_sha256 is of the access that the hub holds now, in lower-case hex, or null when it
    holds none, and then no token passes the proxy. No server is asked and no token is in the answer."""
    with MCP_LOCK:
        held = (MCP.get("sessions") or {}).get(hashlib.sha256(str(session).encode()).hexdigest())
    grant = mcp_reader(held["agent"], connection) if held and isinstance(connection, str) else None
    kept = mcp_connection(mcp_saved()[0], connection) if grant else None
    if not kept or not held["generations"].get(connection) == grant["generation"] == kept.get("generation"):
        return {"valid": False}
    access = mcp_current(connection, kept)
    current = access[0] if access and access[1] > now() else None
    return dict(grant, valid=True, tool=tool,
                token_sha256=current and hashlib.sha256(current.encode()).hexdigest())


def mcp_state(team):
    """The connection of each owner server of team.json, for the catalog of GET /ui/team: connected, when, the scopes,
    the tools of the last check and the problem of a refused refresh. No token and no secret."""
    saved, bad = mcp_saved()
    with MCP_LOCK:
        problems = dict(MCP["problems"])
    state = {}
    for name, entry in ((team.get("mcp") or {})).items():
        if (entry or {}).get("auth") != "oauth":
            continue
        kept = mcp_connection(saved, name) or {}
        ends = kept.get("access_expires_at") if not kept.get("refresh_token") else None
        over = MCP_ENDED if isinstance(ends, (int, float)) and ends - now() <= MCP_REFRESH else None
        state[name] = {"connected": bool(kept), "connected_at": kept.get("connected_at"),
                       "scopes": list(kept.get("scopes") or []), "server": kept.get("server"),
                       "tools": list(kept.get("tools") or []), "access_ends": ends,
                       "problem": problems.get(name) or bad or over,
                       # a definite end (mcp_renew_sweep's): Sign in again helps, which no outage needs
                       "ended": bool(kept) and bool(over or mcp_ended(name, kept))}
    return state


def mcp_key_names():
    """The variable names of the API keys that this fleet holds (owner feature secrets), for a server that needs
    one: a server whose key is not one of these reaches a session without it."""
    return {entry["env"] for entry in logins().values()
            if isinstance(entry, dict) and entry.get("kind") == "api_key" and entry.get("env")}


def mcp_probe_candidates(name, agent=None):
    """Whose machine would run a command server's program: the agent that the owner named, else every worker and
    lead that has this server in team.json now. The manager gets no MCP server, so it is never one of them. The
    owner usually checks a server before it saves it, when no agent has it yet: then the app names the agent."""
    if agent:
        return [agent]
    return sorted(n for n, a in agents().items() if a.get("role") in ("worker", "lead")
                  and name in (a.get("tools") or []))


def mcp_probe_waiting(token):
    """True while one program check still waits for its answer. The hub hands a helper no older one: a check that
    gave up leaves nothing for a machine to run minutes later."""
    with MCP_LOCK:
        probe = MCP["probes"].get(token) if isinstance(token, str) else None
    return bool(probe) and probe["answer"] is None


def mcp_probe_answer(agent, token, found, path, error=None):
    """One machine's answer (POST /helper/mcp/program/<agent>). False when the hub does not wait for it any more: a
    check that gave up, an answer that came twice, or another agent's token. error: the machine's reason why the
    install of a package failed there, or None."""
    with MCP_LOCK:
        probe = MCP["probes"].get(token) if isinstance(token, str) else None
        if not probe or probe["agent"] != agent or probe["answer"] is not None:
            return False
        probe["answer"] = {"found": found, "path": path, "error": error}
        return True


def mcp_probe(names, command, package=None):
    """Ask each of these agents' machines whether it has this program, and wait once for all the answers. Nobody
    runs the program: the helper resolves the name as a task session does (PATH, then ~/.local/bin) and sends back
    what it found. A machine that has not checked in, and one whose Fleet is older than this check, are not asked at
    all, so the hub waits only for a machine that can answer. One row for each agent, in the order given. package:
    the package of a program server that the helper installs (owner feature mcp_packages); then the helper says
    whether that package is in place, and why its install failed there (state failed), and a machine whose Fleet
    cannot install one is not asked."""
    t0, rows, waiting = now(), [], {}

    def label(agent):
        machine = (agents().get(agent) or {}).get("machine")
        return f"{agent} ({machine})" if machine else str(agent)

    def row(agent, state, says, path=None):
        made = {"agent": agent, "machine": (agents().get(agent) or {}).get("machine"), "state": state,
                "path": path, "says": f"{label(agent)}: {says}"}
        rows.append(made)
        return made

    for agent in names[:MCP_PROBE_MAX]:
        if not helper_online(agent, t0):
            row(agent, "not_asked", "not asked, this server has not checked in.")
        elif MCP_PROBE_FEATURE not in helper_features(agent) or (
                package is not None and MCP_PACKAGE_FEATURE not in helper_features(agent)):
            row(agent, "not_asked", "not asked, this server's Founderizer is older than this check.")
        else:
            token = secrets.token_urlsafe(16)
            with MCP_LOCK:
                MCP["probes"][token] = {"agent": agent, "command": command, "asked": t0, "answer": None}
            emit(agent, "mcp_program", f"Does this machine have the program {command}?",
                 extra=dict({"probe": token, "command": command}, **({"package": package} if package else {})))
            waiting[token] = row(agent, "asked", "asked.")
    for agent in names[MCP_PROBE_MAX:]:
        row(agent, "not_asked", f"not asked, one check asks at most {MCP_PROBE_MAX} servers.")
    asked = list(waiting)
    deadline = t0 + MCP_PROBE_WAIT
    while waiting and now() < deadline:
        time.sleep(MCP_PROBE_STEP)
        for token in list(waiting):
            with MCP_LOCK:
                got = (MCP["probes"].get(token) or {}).get("answer")
            if not got:
                continue
            made = waiting.pop(token)
            why = got.get("error") if package else None
            if got["found"]:
                state, says = "found", f"{command} is at {got['path']}."
            elif why:       # the next task session does not install it: it says this reason too, as the check does
                state, says = "failed", f"{command} could not be installed: {why}" + ("" if why.endswith(".") else ".")
            else:
                state, says = "missing", (f"{command} is not installed yet: its next task session installs it."
                                          if package else f"no {command} on its PATH or in ~/.local/bin.")
            made.update(state=state, path=got["path"], says=f"{label(made['agent'])}: {says}")
    for made in waiting.values():
        made.update(state="no_answer",
                    says=f"{label(made['agent'])}: no answer in {MCP_PROBE_WAIT} seconds.")
    with MCP_LOCK:
        for token in asked:
            MCP["probes"].pop(token, None)
    return rows


def check_mcp_server(name, entry, agent=None, new=False):
    """Does one MCP server answer? What POST /ui/mcp/check says about the server the owner is about to save, with no
    change to anything.

    A url server is asked for real: one `initialize` of mcp.check, with this server's saved access token when it is
    connected. A server that answers 401 or 403 is there and wants credentials, which the hub never types for it, so
    that is an answer too and `needs` says which one is missing; a server saved as auth "none" that asks for
    credentials is not. A command server is a program of the agent's own machine, so the hub asks that machine to
    resolve the name, as a task session does, and nobody runs it: `machines` says what each one answered, and a
    machine that was not asked is named with the reason. For both kinds the hub names the API keys that the server
    needs and the fleet does not hold, because that is the other typo that shows only in a session. ValueError (the
    shape) is the caller's 400. agent: whose machine to ask about a command server, for a server that no agent has
    yet; it changes nothing for a url server. new: a server that the owner is about to save, which takes the rules
    of a new write (lifecycle.mcp_server, D33), and the saved token only at the saved server's own address."""
    made = mcp_server(name, entry, new=new)         # ValueError with the reason
    field = lifecycle.mcp_expanded(made)
    if field:           # a saved server of before the rule: no session loads it, so it is not asked
        raise ValueError(f"the MCP server {name}: {lifecycle.MCP_EXPANDS_SAYS[field]}")
    needs = [v for v in tool_needs(made) if v != mcp_variable(name)]
    kind = "url" if "url" in made else "package" if "package" in made else "command"
    result = {"name": name, "kind": kind, "checked": False, "answers": None,
              "needs": None, "says": "", "server": None, "version": None, "tools": [], "note": None,
              "machines": [], "keys": {"needs": needs, "missing": sorted(set(needs) - mcp_key_names())}}
    if kind in ("command", "package"):
        package = made.get("package")
        program = made["command"] if package is None else (package["bin"] or package["name"].rsplit("/", 1)[-1])
        if package is not None:
            result["version"] = package["version"]
        where = mcp_probe(mcp_probe_candidates(name, agent), program, package)
        answered = [w for w in where if w["state"] in ("found", "missing", "failed")]
        open_ones = [w for w in where if w["state"] not in ("found", "missing", "failed")]
        result["machines"] = where
        said = " ".join(w["says"] for w in where)
        what = (f"{package['name']} {package['version']} from {package['registry']} is a program that each agent's "
                f"server installs itself at its first task session with this server, so the hub never runs it"
                if package else f"{program} is a program of the agent's own server, so the hub never runs it")
        if not answered:
            result.update(needs="machine", says=(
                f"{what}, and no server answered this check. " + (said or f"No agent has {name} yet, so there was "
                f"no server to ask: give {name} to an agent, or name one.") +
                " The session's start text says it when the program is not installed."))
            return result
        # what a server lacks that its next task session does not bring: a command's program, or a package whose
        # install failed there (a package that is only missing is installed by that session)
        short = any(w["state"] == ("failed" if package else "missing") for w in answered)
        result.update(checked=True, answers=not short, needs="machine" if short or open_ones else None,
                      says=f"{what}: each server answered for itself and nobody ran it. {said}")
        return result
    key = lifecycle.mcp_fleet_key(made)
    if key:             # a saved server whose key is Fleet's own: no session loads it, so it is not asked
        raise ValueError(f"the MCP server {name}: {lifecycle.mcp_fleet_key_says(key)}")
    access, url = None, made["url"]
    # The saved access token of a connected server goes only to the address that was connected: a check of a new
    # server under a connected name, at another address, asks without it. Else any caller of the owner's route (an AI
    # session of the owner's, or a client that steers one) could send the token to an address of its own choice.
    kept = (TEAM.get("mcp") or {}).get(name)
    if made["auth"] == "oauth" and (not new or isinstance(kept, dict) and kept.get("url") == url):
        saved, bad = mcp_saved()
        if not bad and mcp_connection(saved, name):
            with contextlib.suppress(Refusal):
                access = mcp_access(name)[0]
    local = (" The address is a loopback address, so the hub asked its own server, which is the agent's server "
             "only when the agent works there." if urllib.parse.urlsplit(url).hostname in ("127.0.0.1", "localhost")
             else "")
    # one sentence, in each answer of this check; hub.py names no runtime (test_runtime_table)
    if any(lifecycle.mcp_expanded(made, runtime) for runtime in lifecycle.MCP_LOOSE_RUNTIMES):
        local += (" A Grok or OpenCode agent does not load it: its address holds a $ before a letter, which those "
                  "programs may replace with a variable of the session.")
    try:
        about = mcp.check(url, access)
    except mcp.McpError as e:
        result["checked"] = True
        moved = made["auth"] == "oauth" and isinstance(kept, dict) and kept.get("url") != url and \
            mcp_connection(mcp_saved()[0], name) is not None
        if e.status in (401, 403) and moved:        # a new address under a connected name: the token stayed home
            result.update(answers=True, needs="connect", says=(
                f"{url} answers and asks for a sign-in. The saved sign-in of {name} goes only to {kept.get('url')}: "
                f"save the new address, then Connect again."))
        elif e.status in (401, 403) and made["auth"] == "oauth" and not access:
            has_oauth = None
            try:
                mcp.discover(url, site=mcp_site())
                has_oauth = True
            except mcp.McpError as de:
                if de.why == "no_oauth":
                    has_oauth = False
            result.update(answers=True, needs="connect", oauth=has_oauth,
                          says=f"{url} answers and asks for a sign-in: Connect it.")
        elif e.status in (401, 403) and made["auth"] == "oauth":
            result.update(answers=False, needs="connect",
                          says=f"{url} refused the access that the hub has saved: Connect this server again.")
        elif e.status in (401, 403) and made["auth"] == "key":
            result.update(answers=True, needs="key", says=(
                f"{url} answers and asks for its key. The hub never has it: the agent sends {made['bearer']} from "
                f"its own session, so what the key opens is not checked here."))
        elif e.status in (401, 403):
            result.update(answers=False, says=(
                f"{url} asks for credentials, and this server is saved with auth \"none\": give it \"oauth\" or a "
                f"key."))
        else:
            result.update(answers=False, says=f"{url} did not answer as an MCP server: {mcp_why(e)}")
        result["says"] += local
        return result
    told = f" It calls itself {about['server']}." if about["server"] else ""
    keyless = (f" It answered without a key, so {made['bearer']} itself is not checked."
               if made["auth"] == "key" else "")
    result.update(checked=True, answers=True, server=about["server"], version=about["version"],
                  tools=about["tools"], note=about["note"],
                  says=f"{url} answers as an MCP server with {len(about['tools'])} tool(s).{told}{keyless}"
                       + (f" It listed no tools: {about['note']}" if about["note"] else "") + local)
    return result


def mcp_package_day(today=None):
    """The newest as_of that an owner's write may give a package now: PACKAGE_DAYS before today, in UTC."""
    day = today or datetime.datetime.now(datetime.timezone.utc).date()
    return (day - datetime.timedelta(days=lifecycle.PACKAGE_DAYS)).isoformat()


def mcp_package_age(made, today=None):
    """ValueError when the package of this checked server (mcp_server) takes the registry as of a day less than
    PACKAGE_DAYS ago: the owner's rule that Fleet installs no package newer than that. The helper checks it again by
    its own clock before an install."""
    package = made.get("package")
    if package and package["as_of"] > mcp_package_day(today):
        raise ValueError(f"the MCP server's package {package['name']} is taken as of {package['as_of']}, less than "
                         f"{lifecycle.PACKAGE_DAYS} days ago: use {mcp_package_day(today)} or an earlier day")


def mcp_package_soon(made, today=None):
    """ValueError for a package whose as_of is a day after today (UTC), for every write of team.json (validate_team).
    The 7-day window itself is checked at the owner's write and by the helper before an install, so a clock that
    steps back blocks no write of an entry that was right."""
    package = made.get("package")
    day = today or datetime.datetime.now(datetime.timezone.utc).date()
    if package and package["as_of"] > day.isoformat():
        raise ValueError(f"the MCP server's package {package['name']} is taken as of {package['as_of']}, a day that "
                         f"has not come")


def mcp_prerelease(registry, version):
    """True for a version that its registry marks as a test release: npm's 1.2.3-beta.1, PyPI's 1.2rc1 or 1.2.dev3."""
    return "-" in version if registry == "npm" else bool(re.search(r"[A-Za-z]", version.split("+")[0].replace(
        "post", "")))


def mcp_version_key(version):
    """A sort key of a version by its numbers, which is enough to find the newest of a registry's releases."""
    return [int(x) for x in re.findall(r"[0-9]+", re.split(r"[-+]", version)[0])[:6]]


def mcp_lookup_open(request, timeout):
    """One read of a registry's record for mcp_package_lookup (a seam for the tests)."""
    return urllib.request.urlopen(request, timeout=timeout)


def mcp_package_lookup(registry, name, version=None, today=None, fetch=None):
    """What POST /ui/mcp/package answers: the version of a package that Fleet may install now, and the day as of which
    every dependency is taken (the owner's rule: nothing newer than PACKAGE_DAYS). With a version: that version, when it
    was published before that day. Without one: the newest release that was, not a test release. The hub reads the
    registry's own record (npm's registry, PyPI's JSON API), at most MCP_LOOKUP_MOST bytes. ValueError (Coded): no
    such package or version, or only newer ones; Refusal 502 with its code: the registry did not answer (rule 8 of
    COORDINATION.md)."""
    as_of = mcp_package_day(today)
    lifecycle.mcp_package("package", {"registry": registry, "name": name, "version": version or "0", "as_of": as_of})
    if registry == "npm":
        url = NPM_RECORDS + urllib.parse.quote(name, safe="@")
    else:
        url = PYPI_RECORDS + re.sub(r"[-_.]+", "-", name).lower() + "/json"
    try:
        with (fetch or mcp_lookup_open)(urllib.request.Request(
                url, headers={"User-Agent": mcp.AGENT, "Accept": "application/json"}), timeout=MCP_LOOKUP_WAIT) as r:
            raw = r.read(MCP_LOOKUP_MOST + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise refusal_words.Coded("package_unknown", registry=registry, name=name) from None
        raise Refusal(502, code="package_unread", names={"registry": registry, "name": name,
                                                         "http_status": e.code}) from None
    except (urllib.error.URLError, OSError, http.client.HTTPException):
        raise Refusal(502, code="package_registry_away", names={"registry": registry}) from None
    if len(raw) > MCP_LOOKUP_MOST:
        raise Refusal(502, code="package_record_large", names={"name": name, "registry": registry,
                                                               "megabytes": MCP_LOOKUP_MOST >> 20})
    try:
        record = json.loads(raw)
    except ValueError:
        record = None
    if not isinstance(record, dict):
        raise Refusal(502, code="package_no_record", names={"registry": registry, "name": name})
    published, bins = {}, {}
    if registry == "npm":
        times, versions = record.get("time") or {}, record.get("versions") or {}
        for v, made in versions.items() if isinstance(versions, dict) else ():
            if isinstance(v, str) and isinstance(times.get(v), str) and lifecycle.PACKAGE_VERSION.fullmatch(v):
                published[v] = times[v][:19]
                given = made.get("bin") if isinstance(made, dict) else None
                bins[v] = sorted([name.rsplit("/", 1)[-1]] if isinstance(given, str) else
                                 [k for k in given if isinstance(k, str)] if isinstance(given, dict) else [])
    else:
        for v, files in (record.get("releases") or {}).items():
            times = [f.get("upload_time_iso_8601") for f in files or [] if isinstance(f, dict) and not f.get("yanked")]
            times = [x for x in times if isinstance(x, str)]
            if isinstance(v, str) and times and lifecycle.PACKAGE_VERSION.fullmatch(v):
                published[v] = min(times)[:19]
    old_enough = {v: at for v, at in published.items() if at < as_of + "T00:00:00"}
    if version:
        if version not in published:
            raise refusal_words.Coded("package_no_version", registry=registry, version=version, name=name)
        if version not in old_enough:
            ready = [v for v in old_enough if not mcp_prerelease(registry, v)]
            newest = max(ready, key=mcp_version_key) if ready else None
            if newest:
                raise refusal_words.Coded("package_too_new_older", name=name, version=version,
                                          day=published[version][:10], days=lifecycle.PACKAGE_DAYS, newest=newest)
            raise refusal_words.Coded("package_too_new", name=name, version=version, day=published[version][:10],
                                      days=lifecycle.PACKAGE_DAYS)
        chosen = version
    else:
        ready = [v for v in old_enough if not mcp_prerelease(registry, v)]
        if not ready:
            raise refusal_words.Coded("package_none_old", name=name, days=lifecycle.PACKAGE_DAYS)
        chosen = max(ready, key=mcp_version_key)
    releases = [v for v in published if not mcp_prerelease(registry, v)]
    newest = max(releases, key=mcp_version_key) if releases else chosen
    return {"registry": registry, "name": name, "version": chosen, "as_of": as_of,
            "published": published[chosen][:10], "newest": newest, "bins": bins.get(chosen, [])}


def mcp_registry_publisher(record):
    """Who publishes a server of the MCP Registry, from the namespace of its name, which the registry checks when a
    server is published (com.acme/x is acme.com; io.github.acme/x is github.com/acme). Its site and repository are
    the publisher's own words, so they say nothing here."""
    space = str(record.get("name") or "").split("/")[0].split(".")
    if space[:2] == ["io", "github"] and len(space) > 2:
        return "github.com/" + space[2][:40]
    return ".".join(reversed(space))[:60]


def mcp_registry_words(value, most):
    """One line of a registry record's own words for the owner's page: no control or format character (no
    right-to-left mark can turn a title around), white space as single spaces, at most `most` characters."""
    text = "".join(" " if unicodedata.category(c) == "Cc" else c for c in str(value or "")
                   if unicodedata.category(c) not in ("Cf", "Co", "Cs"))
    return " ".join(text.split())[:most]


def mcp_registry_remote(remote):
    """True for a remote of a registry record that Fleet can reach: streamable HTTP at https with a public DNS name
    (mcp_public_name: no address in any form, no name of this machine or of a private network), whose only required
    or secret header is Authorization. A record is anybody's words, so the hub takes no address of its own network
    from one; a public name that resolves to such an address is still possible, and TLS's name check limits it."""
    if not isinstance(remote, dict) or remote.get("type") != "streamable-http":
        return False
    url = remote.get("url")
    if lifecycle.mcp_expands(url):      # an address that a session would replace: the form's Add refuses it
        return False
    host = urllib.parse.urlsplit(url).hostname if isinstance(url, str) and lifecycle.mcp_address(url) else None
    if not host or urllib.parse.urlsplit(url).scheme != "https" or not mcp_public_name(host):
        return False
    headers = remote.get("headers") or []
    return isinstance(headers, list) and all(
        isinstance(h, dict) and (str(h.get("name")).lower() == "authorization" or not (h.get("isSecret") or
                                                                                         h.get("isRequired")))
        for h in headers)


def mcp_public_name(host):
    """True for a host name of the public DNS: with a dot, no address in any form (dotted, hexadecimal, octal or IPv6,
    which a resolver takes as an address), not localhost, and no private ending (MCP_PRIVATE_HOSTS), after a trailing
    dot. A name can still resolve to a private address; TLS's name check is what limits that."""
    import ipaddress
    name = host.strip("[]").rstrip(".").lower()
    if not name.isascii():              # a full-width or other form that a resolver turns into ASCII: check that form
        try:
            name = name.encode("idna").decode("ascii").rstrip(".").lower()
        except UnicodeError:
            return False
    try:
        ipaddress.ip_address(name)
        return False
    except ValueError:
        pass
    labels = name.split(".")
    if len(labels) < 2 or name == "localhost" or name.endswith(MCP_PRIVATE_HOSTS) or \
            all(re.fullmatch(r"(?:0x[0-9a-f]*|[0-9]+)", label) for label in labels):
        return False
    return True


def mcp_registry_server(record):
    """One server of the MCP Registry as Find a server shows it and as the form takes it, or None for one that Fleet
    cannot run: a remote server that mcp_registry_remote takes (auth key when it has a secret Authorization header,
    else oauth), or a program of npm or PyPI over stdio that needs no argument of its own. A program's environment
    variables are its settings, and those that the record marks secret, or that have a secret's name
    (lifecycle.secret_name), are its keys. A record that does not have this shape is no server."""
    if not isinstance(record, dict) or not isinstance(record.get("name"), str):
        return None
    title = mcp_registry_words(record.get("title") or record["name"].rsplit("/", 1)[-1], 60)
    about = {"id": record["name"][:200], "title": title or mcp_registry_words(record["name"], 60),
             "publisher": mcp_registry_publisher(record),
             "description": mcp_registry_words(record.get("description"), 200),
             "version": mcp_registry_words(record.get("version"), 40)}
    for remote in record.get("remotes") or []:
        if mcp_registry_remote(remote):
            secret = any(isinstance(h, dict) and h.get("isSecret") for h in remote.get("headers") or [])
            return dict(about, kind="remote", url=remote["url"], auth="key" if secret else "oauth", package=None,
                        settings=[], keys=[], args=[])
    for package in record.get("packages") or []:
        if not isinstance(package, dict) or package.get("registryType") not in lifecycle.MCP_REGISTRIES or \
                not isinstance(package.get("transport") or {}, dict) or \
                (package.get("transport") or {}).get("type", "stdio") != "stdio":
            continue
        arguments = [a for a in package.get("packageArguments") or [] if isinstance(a, dict) and a.get("isRequired")]
        if any(not isinstance(a.get("value"), str) or not a["value"] for a in arguments):
            continue                    # it needs an argument of its own, which the form does not ask for
        fixed = [w for a in arguments for w in ([a["name"], a["value"]] if a.get("type") == "named" and
                                                isinstance(a.get("name"), str) else [a["value"]])]
        if not all(lifecycle.plain_value(w, lifecycle.MCP_ARG_MOST) and w for w in fixed) or \
                len(fixed) > lifecycle.MCP_ARGS_MOST:
            continue
        name, version = package.get("identifier"), package.get("version")
        try:
            lifecycle.mcp_package("found", {"registry": package["registryType"], "name": name,
                                            "version": version if isinstance(version, str) else "0",
                                            "as_of": "2026-01-01"})
        except ValueError:
            continue
        settings, keys = [], []
        for variable in package.get("environmentVariables") or []:
            own = variable.get("name") if isinstance(variable, dict) else None
            if not lifecycle.setting_name(own):
                continue
            row = {"name": own, "description": mcp_registry_words(variable.get("description"), 200),
                   "required": variable.get("isRequired") is True}
            if variable.get("isSecret") is True or lifecycle.secret_name(own):
                keys.append(row)
            else:
                default = variable.get("default")
                settings.append(dict(row, default=default if lifecycle.plain_value(default, lifecycle.MCP_SETTING_MOST)
                                     else None))
        return dict(about, kind="program", url=None, auth="none", settings=settings[:16], keys=keys[:8], args=fixed,
                    package={"registry": package["registryType"], "name": name,
                             "version": version if isinstance(version, str) and
                             lifecycle.PACKAGE_VERSION.fullmatch(version) else None})
    return None


def mcp_registry_find(words, fetch=None):
    """What POST /ui/mcp/find answers: the servers of the official MCP Registry whose name has these words, in their
    newest version, as mcp_registry_server makes them, at most MCP_FIND_MOST. The registry is a list that anybody can
    publish to: the result names who publishes each server, and the owner decides. A record that breaks the reading is
    left out, and the search goes on. Refusal 502 with its code: the registry did not answer."""
    query = urllib.parse.urlencode({"search": words, "limit": 50, "version": "latest"})
    try:
        with (fetch or mcp_lookup_open)(urllib.request.Request(
                f"{MCP_REGISTRY}?{query}", headers={"User-Agent": mcp.AGENT, "Accept": "application/json"}),
                timeout=MCP_LOOKUP_WAIT) as r:
            raw = r.read(MCP_LOOKUP_MOST + 1)
    except (urllib.error.URLError, OSError, http.client.HTTPException):
        raise Refusal(502, code="mcp_registry_away") from None
    try:
        answer = json.loads(raw) if len(raw) <= MCP_LOOKUP_MOST else None
    except ValueError:
        answer = None
    if not isinstance(answer, dict) or not isinstance(answer.get("servers"), list):
        raise Refusal(502, code="mcp_registry_no_list")
    found, seen = [], set()
    for item in answer["servers"]:
        try:
            made = mcp_registry_server(item.get("server") if isinstance(item, dict) else None)
        except (ValueError, TypeError, AttributeError, KeyError):
            made = None
        if made and made["id"] not in seen:
            seen.add(made["id"])
            found.append(made)
    return {"servers": found[:MCP_FIND_MOST], "more": len(found) > MCP_FIND_MOST}


def mcp_renew_sweep(t0):
    """The owner's "Row and Needs you" (15 November 2026): the fleet manager hears once when the access of an owner
    server with Connect ended (the server refused the saved access for good: invalid_grant, invalid_client or
    unauthorized_client, or an access token that cannot renew ran out), and once when such an access ends within
    MCP_RENEW_SOON, so that it asks the owner on Needs you to sign in again in Settings, Apps. An outage is no end.
    The message has fixed words and the server's title only: a server's own error text never reaches the manager.
    Each mark keeps the connection it is about (connected_at and generation, mcp_mark), so the same end is told once
    also after a restart of the hub, and a new Connect clears it; the mark of a server that is gone goes too. At most
    every MCP_RENEW_EVERY seconds, and nothing at all in a fleet without a server with Connect."""
    connects = {n: e for n, e in (TEAM.get("mcp") or {}).items() if isinstance(e, dict) and e.get("auth") == "oauth"}
    # a server that no session loads (lifecycle.mcp_expanded) asks for no sign-in
    servers = {n: e for n, e in connects.items() if not lifecycle.mcp_expanded(e)}
    marks = {r["k"][len("mcp_renew:"):]: r["k"] for r in q("SELECT k FROM kv WHERE k >= ? AND k < ?",
                                                           kv_range("mcp_renew:"))}
    if not servers and not marks:
        return
    if t0 - float(kv_get("mcp_renew_at", 0) or 0) < MCP_RENEW_EVERY:
        return
    with area("quiet"):
        kv_set("mcp_renew_at", t0)
    saved, bad = mcp_saved() if servers else ({}, None)
    for name in sorted(set(marks) - set(connects)):
        with area("quiet"):
            kv_set(marks[name], None)
    for name, server in () if bad else sorted(servers.items()):     # a file that is not readable now says no end
        title = server.get("title") or name
        kept = mcp_connection(saved, name) or {}        # one look: what is said is of the connection that the mark names
        ends = kept.get("access_expires_at") if not kept.get("refresh_token") else None
        ends = ends if isinstance(ends, (int, float)) else None
        why, mark = kept and mcp_ended(name, kept), mcp_mark(name, kept)
        if why or ends is not None and ends - t0 <= MCP_REFRESH:
            event, words = "ended", MCP_END_SAYS[why or "refused"]
        elif ends is not None and ends - t0 <= MCP_RENEW_SOON:
            event, words = f"soon:{int(ends)}", (f"ends on {time.strftime('%d %B %Y', time.gmtime(ends))}, and this "
                                                 f"connection has no renewal")
        else:
            if name in marks and not mark:      # a new Connect: its next end is told again
                with area("quiet"):
                    kv_set(marks[name], None)
            continue
        if mark.get("event") in (event, "ended"):
            continue                    # told already; an end is not told again as "soon" for the same connection
        text = (f"[hub] The access of the MCP server {title} ({name}) {words}. Ask the owner on Needs you to sign in "
                f"again: Settings, Apps, MCP servers, Sign in again on its row. Agents get no token of it until then.")
        with transaction():             # the mark and the message together: a crash loses neither alone
            event_rows([(manager_name(), "say", None, text, None)], t0)
            DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                       (f"mcp_renew:{name}", json.dumps({"event": event, "connected_at": kept.get("connected_at"),
                                                         "generation": kept.get("generation")}, sort_keys=True)))


def mcp_forget(name):
    """The owner ended this server's connection: what the hub holds of it in memory goes, and a sign-in that its server
    still answers writes nothing (ui_mcp_finish)."""
    with MCP_LOCK:
        for part in ("tokens", "ended", "kinds", "finishing", "refused", "failed"):
            MCP.setdefault(part, {}).pop(name, None)
        if MCP["problems"].pop(name, None) is not None:
            changed()


def save_mcp(body, _vault=None):
    """One owner change of team.json "mcp": a new server, a changed one, or a delete, which also takes the server from
    every agent that had it. A delete, and a change of what the server is (MCP_BOUND), end the owner's connection of it
    and every read grant on it."""
    name, entry, deleting = body["name"], body.get("server"), body.get("delete") is True
    was = []            # the server's entry in team.json before this write, or None

    def change(team):
        servers = dict(team.get("mcp") or {})
        was[:] = [servers.get(name)]
        if deleting:
            if name not in servers:
                raise Refusal(404, f"no MCP server {name}")
            del servers[name]
        elif servers.get(name) == entry:
            return False
        else:
            servers[name] = entry
        old = was[0] if isinstance(was[0], dict) else None
        moved = not deleting and old is not None and any(old.get(k) != (entry or {}).get(k) for k in MCP_BOUND)
        if (deleting or moved) and (old or {}).get("auth") == "oauth":
            saved_before, bad_before = mcp_saved()
            if bad_before:
                raise Refusal(409, bad_before)
            if name in (saved_before.get("servers") or {}):
                unready = google_key_ready()
                if unready:
                    raise google_file_refusal(unready)
        for agent in team["agents"].values() if deleting else ():       # it reaches no session any more
            for held in ("tools", "tool_reads"):
                kept = [x for x in agent.get(held) or [] if x != name]
                if kept:
                    agent[held] = kept
                elif agent.get(held):
                    del agent[held]
        if servers:
            team["mcp"] = dict(sorted(servers.items()))
        else:
            team.pop("mcp", None)
        return True
    what = f"removed the MCP server {name}" if deleting else f"added or changed the MCP server {name}"
    result = save_integration(body["base_sha256"], change, f"Owner {what}")
    if result["changed"]:
        # a new server says the next step once; one that signs in (oauth) says it at its Connect, after this save. The
        # app saves a found server with oauth first, and again with none when the server has no Connect (no_oauth),
        # so a server that leaves oauth with no connection says it too
        old = was[0] if was and isinstance(was[0], dict) else None
        first = not deleting and (entry or {}).get("auth", "none") != "oauth" and (
            old is None or old.get("auth") == "oauth" and mcp_connection(mcp_saved()[0], name) is None)
        # The owner's connection keeps no use when its server is gone, and is no longer this server's when its address
        # or its sign-in changed: else the next check (check_mcp_server) and each task session (helper_mcp) would send
        # the saved token to the new address. A Connect at the new address is a new one (ui_mcp_finish refuses a
        # Connect whose address changed while it ran).
        moved = not deleting and old is not None and any(old.get(k) != (entry or {}).get(k) for k in MCP_BOUND)
        if deleting or moved:
            with LOCK:          # a Connect's finish and a rotated token write this file too
                saved, bad = mcp_saved()
                if not bad and name in (saved.get("servers") or {}):
                    try:
                        mcp_store(dict(saved, servers={k: v for k, v in saved["servers"].items() if k != name}))
                    except GoogleKeyError:
                        raise google_file_refusal(refusal_words.words("google_file_key")) from None
                mcp_forget(name)
        emit(manager_name(), "say", f"[hub] The owner {what}. An agent gets it in its next task session." +
             (team_no_holder_for(f"tool:{name}") if first else ""))
    return dict(result, name=name, deleted=deleting, server=None if deleting else entry)


def save_integration(base, change, message, by="owner", left=()):
    """One owner change of the agents' repos or tools: change(team) edits team.json at the hub revision and says
    whether anything changed. Checked, committed through the hub and applied at once: each next task session of an
    agent gets it from the hub at its start. base None: the revision that the hub has now, for a write that changes one
    entry and can never undo another one (the manager's grant_access). by: who the hub logs it under. left: the chat
    app account IDs that change() takes out of the fleet, read after it ran (apply_team)."""
    rev = kit_revision(fresh=True)
    team, current, _ = team_view(rev)
    if base is not None and base != current:
        raise Conflict(code="team_changed", sha256=current)
    if not change(team):
        return {"revision": rev, "sha256": current, "changed": False}
    try:
        validate_team(team)
    except ValueError as e:
        raise Refusal(400, str(e)) from None
    data = (json.dumps(team, indent=2) + "\n").encode()
    # an agent's or the owner's why is in the message (door_hold, door_gitops, door_rollout): no control character
    message = CONTROL.sub(" ", message)
    commit = commit_kit_file("team.json", data, message)
    apply_team(team, left=left)
    log(by, f"{message} in {commit[:12]}")
    return {"revision": commit, "sha256": hashlib.sha256(data).hexdigest(), "changed": True}


def integrations_view(team, lines):
    """GET /ui/team (owner features integrations and google): each line's repos, tools and Google levels at this
    revision, the tool catalog, whether the hub has its GitHub App file, and the Google connection."""
    for line in lines:
        a = team["agents"].get(line["agent"]) or {}
        line.update(repos=dict(a.get("repos") or {}), tools=list(a.get("tools") or []), google=dict(a.get("google") or {}))
    try:
        found = github_app()
        app, app_id, problem = found is not None, found[0] if found else None, None
    except GitHubError as e:
        app, app_id, problem = False, None, str(e)
    door = door_conf() is not None      # DevOps plan 13, item 4: the door mints every token, with the same App
    app, app_id = app or door, app_id or (door_app_id() if door else None) or \
        next(iter(sorted(((team.get("door") or {}).get("github_apps") or {}).items())), (None, None))[1]
    state = mcp_state(team)
    tools = {name: dict({k: v for k, v in tool.items()
                         if k in ("title", "command", "args", "url", "runtimes", "custom", "auth") or
                         tool.get("custom") and k in ("package", "settings", "env")},
                        needs=tool_needs(tool), **state.get(name, {}))
             for name, tool in tool_catalog(team).items()}
    unreached = github_unreached(r for line in lines for r in line["repos"]) if app else {}
    # plan 13, item 4: the GitHub App rows show their form while the item that asks for the App's new key is open
    renew = door_renewal() or {}
    renew = door and renew.get("step") == "ask" and q1("SELECT 1 FROM needs WHERE github_key=? AND answer IS NULL",
                                                       (renew.get("owner"),)) is not None
    return {"tools": tools, "github": {"app": app, "app_id": app_id, "problem": problem, "unreached": unreached,
                                       "door": door, "renew": renew},
            "google": google_view(team)}


def known_agents(team, names):
    unknown = sorted(set(names) - set(team["agents"]))
    if unknown:
        raise Refusal(400, "no such agent: " + ", ".join(unknown))


def vendor_repo_check(team, names, levels):
    """POST /ui/team/repos: refused (400, repo_vendor) when the change gives an agent of `levels` ({agent: level, or
    None for a take-back}) one of the product's own repositories of `names` at a level that it does not hold now. The
    door refuses them in every fleet (door_targets.vendor), so such a grant would be taken and never work: the agent's
    clone fails. A take-back passes, and so does a hold that stays as it is, so a grant from before (validate_team
    keeps it) leaves by a write that names the other agents as they are, as the owner MCP's grant_access sends one."""
    import door_targets
    for one in names:
        if door_targets.vendor(one) and any(
                level and ((team["agents"][name].get("repos") or {}).get(one) != level)
                for name, level in levels.items()):
            raise Refusal(400, code="repo_vendor", names={"repo": one})


def save_repo(body):
    """Who may use one GitHub repository, and how: {agent: read | write | deploy}. An agent that is not named loses
    it; {} removes the repository from every agent. repo may be a list: each of them gets this access, in one change.
    With agent and level instead of access (owner feature repo_picker), only that agent's access to each repository
    changes, and level null takes them away from it: the other agents keep theirs."""
    if "agent" in body:
        return save_agent_repos(body)
    repo, access = body["repo"], body["access"]
    names = repo if isinstance(repo, list) else [repo]

    def change(team):
        known_agents(team, access)
        vendor_repo_check(team, names, access)
        changed = False
        for name, a in team["agents"].items():
            repos = dict(a.get("repos") or {})
            before = dict(repos)
            for one in names:
                repos.pop(one, None)
                if name in access:
                    repos[one] = access[name]
            if repos != before:
                changed = True
                if repos:
                    a["repos"] = dict(sorted(repos.items()))
                else:
                    a.pop("repos", None)
        return changed
    what = f"{len(names)} repositories" if isinstance(repo, list) else repo
    result = save_integration(body["base_sha256"], change, f"Owner changed the access to {what}")
    if result["changed"]:
        words = ", ".join(f"{n} {v}" for n, v in sorted(access.items())) or "no agent"
        emit(manager_name(), "say", ((f"[hub] The owner changed who may use the GitHub repository {repo}: {words}. An "
                                      f"agent gets it in its next task session.") if not isinstance(repo, list) else
                                     (f"[hub] The owner changed who may use {len(names)} GitHub repositories "
                                      f"({named_few(names)}): {words}. An agent gets them in its next task session."))
             + door_round_next(any(door_lacks(name, names) for name in access)))
    return dict(result, repo=repo, access=access)


def save_agent_repos(body):
    """save_repo for one agent: it gets level on each repository, or loses each one with level null, in one change and
    one message to the manager; every other agent keeps what it holds."""
    repo, agent, level = body["repo"], body["agent"], body["level"]
    names = repo if isinstance(repo, list) else [repo]

    def change(team):
        known_agents(team, {agent: level or "read"})
        vendor_repo_check(team, names, {agent: level})
        a = team["agents"][agent]
        repos = dict(a.get("repos") or {})
        before = dict(repos)
        for one in names:
            repos.pop(one, None)
            if level:
                repos[one] = level
        if repos == before:
            return False
        if repos:
            a["repos"] = dict(sorted(repos.items()))
        else:
            a.pop("repos", None)
        return True
    what = f"{len(names)} repositories" if isinstance(repo, list) else repo
    result = save_integration(body["base_sha256"], change, f"Owner changed {agent}'s access to {what}")
    if result["changed"]:
        held = f"GitHub repositories ({named_few(names)})" if isinstance(repo, list) else f"the GitHub repository {repo}"
        count = f"{len(names)} " if isinstance(repo, list) else ""
        emit(manager_name(), "say", "[hub] The owner " + (f"gave {agent} {level} access to {count}{held}" if level else
                                                           f"took {count}{held} away from {agent}") +
             ". An agent gets the change in its next task session." + door_round_next(door_lacks(agent, names)))
    return dict(result, repo=repo, agent=agent, level=level)


def save_tool(body):
    """Which agents get one tool of the catalog in their task sessions. Each agent that the owner's tick adds gets the
    owner's record of that hold, so a newer tick of theirs counts over an older grant of the manager's (owner_gave:
    a kept OAuth app's token goes only to a hold that the owner gave, mcp_hold_kept)."""
    tool, chosen = body["tool"], body["agents"]
    gained = []

    def change(team):
        known_agents(team, chosen)
        changed = False
        gained[:] = []
        for name, a in team["agents"].items():
            old = list(a.get("tools") or [])
            new = sorted({t for t in old if t != tool} | ({tool} if name in chosen else set()))
            if set(new) != set(old):
                changed = True
                if tool in new and tool not in old:
                    gained.append(name)
                if new:
                    a["tools"] = new
                else:
                    a.pop("tools", None)
        return changed
    result = save_integration(body["base_sha256"], change, f"Owner changed the agents of the tool {tool}")
    if result["changed"] and gained and result.get("revision"):
        with transaction():
            for name in gained:
                resource_record(f"tool:{tool}", name, "use", "owner", result["revision"])
    if result["changed"]:
        emit(manager_name(), "say", f"[hub] The owner changed who has the tool {tool}: {', '.join(chosen) or 'no agent'}. "
             f"An agent gets it in its next task session.")
    return dict(result, tool=tool, agents=chosen)


def manager_flag_shown():
    """The manager's warning words as the owner's screens show them (the board, GET /ui/state and /ui/mobile): none for a
    held kind, which its helper puts right by itself (manager_flag_update)."""
    return None if kv_get("mgr_flag_held") else kv_get("mgr_flag")


def manager_warning():
    """The current manager warning episode: its kind and when that kind started (owner API 1.3). A `down` says which
    one it is in `cause` (16 November 2026): `not_running`, its helper answers and its window is gone, which its
    helper starts again by itself, so the owner's apps give it Report a problem; or `server_silent`, its server went
    silent with a message waiting, whose band keeps the manager's page."""
    kind, since = kv_get("mgr_flag_kind"), kv_get("mgr_flag_since")
    if not (kind and since) or kv_get("mgr_flag_held"):     # held: its helper puts it right (manager_flag_update)
        return None
    warning = {"kind": kind, "since": float(since)}
    if kind == "down":
        warning["cause"] = "not_running" if kv_get("mgr_flag") == MANAGER_NOT_RUNNING else "server_silent"
    return warning


CHECK_WAIT = 60      # seconds a requested machine check may take before it counts as failed or offline
# The AI providers build (the coordinator's decision D12): a helper whose `account` item runs long (a model server's
# check takes minutes) sends a first report with that item in state CHECKING, and the check's wait then ends on the
# helper's next report, not at CHECK_WAIT. kv CHECK_RUNNING<check id> (the agent) marks it while it runs.
CHECKING = "checking"
CHECK_RUNNING = "check_running:"
# The detail of such a check that the owner's new request ended (the coordinator's decision D20). Proposed, not
# approved: the new check stands in its place at once, so the owner's apps show this only in a check's history.
CHECK_REPLACED = "Replaced by a new check."
# D21: a check that the hub asks itself, at a change of what a model account's check proves (the agent's model, the
# account's model or address, the agent's server), waits for the helper's report that holds those settings
# (check_holds) and only then goes out: kv CHECK_AFTER<check id> (the agent) marks it until then.
CHECK_AFTER = "check_after:"
# W1 of the fourth review: the probe job of one check, so that its report ends that job and no newer check's.
CHECK_PROBE = "check_probe:"
# The coordinator's decision D27 (the fifth review X7, as lane S3 measured it on 15 November 2026: four checks at once
# of one llama.cpp server with -c 65536 all failed "Its context is smaller than 64,000 tokens.", and each passes
# alone): the hub sends the checks of the agents of one model server one after the other. kv CHECK_QUEUED<check id>
# (the agent) marks a check that waits for its turn, which it gets at its helper's report after the earlier one ended.
CHECK_QUEUED = "check_queued:"
CHECK_MARKS = (CHECK_RUNNING, CHECK_AFTER, CHECK_PROBE, CHECK_QUEUED)


def check_view(r):
    """A machine check as the owner's answers give it. waits_for (the coordinator's decision D22): what a requested
    check waits for, so that a new request replaces it (start_machine_check): "account", its account item that runs
    long (D12), or "settings", the helper's load of the settings of a check that the hub asked itself (D21); null
    for each other check, which a new request gives back as before."""
    return {"id": r["id"], "state": r["state"], "requested_at": r["requested"], "completed_at": r["completed"],
            "detail": r["detail"], "waits_for": check_waits(r["id"]) if r["state"] == "requested" else None} \
        if r else None


def check_waits(cid):
    """"account" while a requested check waits for its account item (D12), "settings" while one that the hub asked
    itself waits for its helper's settings (D21), "turn" while one waits for the check of another agent of its model
    server to end (D27), else None: a new request replaces such a check (D20, D21)."""
    return "account" if kv_get(CHECK_RUNNING + str(cid)) else "settings" if kv_get(CHECK_AFTER + str(cid)) else \
        "turn" if kv_get(CHECK_QUEUED + str(cid)) else None


def server_check_out(agent):
    """True while a check of another agent of this agent's model server is out: sent to its helper and not ended
    (D27). Only for an account of kind server: a key account's check is one call to its provider."""
    held = lifecycle.model_account(team_read(), agents().get(agent))
    if not held or held["kind"] != "server":
        return False
    others = [n for n, a in agents().items() if n != agent and a.get("account") == held["id"]]
    return any(not kv_get(CHECK_AFTER + str(c["id"])) and not kv_get(CHECK_QUEUED + str(c["id"]))
               for n in others for c in q("SELECT id FROM machine_checks WHERE agent=? AND state='requested'", (n,)))


def check_ended(cid):
    """The end of a check's marks, and of its own probe job (W1), when a new request replaced it."""
    probe = kv_get(CHECK_PROBE + str(cid))
    if probe and str(probe).isdigit():
        q("UPDATE jobs SET finished=COALESCE(finished,?) WHERE id=? AND kind='probe'", (now(), int(probe)))
    for mark in CHECK_MARKS:
        kv_set(mark + str(cid), None)


def settle_checks(t0):
    """A check whose report did not come in time: offline when the helper has not checked in since it was asked,
    otherwise failed (the helper is there but sent no report, for example an older helper)."""
    # D20: the mark of a check that no longer waits (answered, replaced, or gone with its agent's removal) goes
    for mark in CHECK_MARKS:
        q("DELETE FROM kv WHERE k >= ? AND k < ? AND k NOT IN (SELECT ? || id FROM machine_checks WHERE "
          "state='requested')", (*kv_range(mark), mark))
    for c in q("SELECT * FROM machine_checks WHERE state='requested' AND requested < ?", (t0 - CHECK_WAIT,)):
        if check_waits(c["id"]):
            continue        # D12: its account item runs; D21: its helper has not loaded its settings yet
        seen = (q1("SELECT last_seen FROM agents WHERE name=?", (c["agent"],)) or {"last_seen": None})["last_seen"]
        offline = not seen or seen < c["requested"]
        name = shown_role(c["agent"])          # the server check's line, which he reads
        q("UPDATE machine_checks SET state=?, completed=?, detail=? WHERE id=?",
          ("offline" if offline else "failed", t0,
           f"{name} has been silent since the check was asked." if offline else
           f"{name} sent no report in {CHECK_WAIT} seconds.", c["id"]))
        # The coordinator's decision D23 (the fifth review, X1): its probe job ends with it. Each check keeps its own
        # (W1), and a report of an ended check ends none, so without this the job stayed open until the hub started
        # again, and the agent's sign-out and runtime switch were refused. A check from before that mark ends each
        # open probe job of its agent that is no newer than it.
        if kv_get(CHECK_PROBE + str(c["id"])):
            check_ended(c["id"])
        else:
            q("UPDATE jobs SET finished=COALESCE(finished,?) WHERE agent=? AND kind='probe' AND finished IS NULL "
              "AND created<=?", (t0, c["agent"], c["requested"] + 1))


# **The hub asks again by itself** (the owner's direction of 20 December 2026: a fault that can pass is healed, not
# shown), while automatic releases are on: a machine that reports, runs an earlier commit than the hub and has no update
# under way, because nobody asked it or because its last update failed. The first wait, each next one twice as long up
# to the longest, and the most tries for one release: 5, 10, 20, 40, 80 and 120 minutes, about four and a half hours.
# The next release, which asks every machine itself (release_asks), starts the count again.
UPDATE_RETRY_FIRST = 300
UPDATE_RETRY_LONGEST = 7200
UPDATE_RETRY_MOST = 6
UPDATE_RETRIES = "update_retries"       # kv: {agent: [the applied release's revision, the tries, since when]}


def server_refused(agent, desired):
    """Whether the release that this hub runs did not start on the server of `agent` (start_refused): for the agent
    itself, for another agent there, or for its server service. The health page says that once for the server
    (refused_starts), and an update that is asked again ends in the same refusal."""
    applied, server = applied_release()[0], agents()[agent].get("machine")
    for name, a in agents().items():
        if name != agent and (not server or a.get("machine") != server):
            continue
        st = q1("SELECT data, reported FROM machine_status WHERE agent=?", (name,))
        data = json.loads(st["data"]) if st else {}
        if st and start_refused(data.get("start_check"), data.get("revision"), now() - st["reported"] > MACHINE_STALE,
                                desired, applied):
            return True
    reading = server_reading(server, []) if server else None
    return bool(reading) and start_refused(reading["start_check"], reading["revision"], reading["stale"], desired,
                                           applied)


def retry_update(agent, rev, desired):
    """Inside LOCK, at a status report of `agent`, whose machine runs `rev`: ask it again for its update when it is
    due (UPDATE_RETRY_FIRST). The reason of a failure is not read from its words: each one counts as passing, except
    a release that did not start on the server (server_refused), and UPDATE_RETRY_MOST ends the tries of one that
    does not pass. A commit that the hub does not have can be a later one, so its machine is not asked."""
    up = q1("SELECT state, requested, finished FROM machine_updates WHERE agent=?", (agent,))
    if not desired or not isinstance(rev, str) or not REVISION.match(rev) or \
            up and up["state"] in ("requested", "waiting_idle", "updating") or same_code(rev, desired) or \
            not releases_automatic():
        return
    release, t0 = applied_release()[0] or "", now()
    kept = {n: r for n, r in json.loads(kv_get(UPDATE_RETRIES) or "{}").items() if n in agents() and r[0] == release}
    if agent not in kept:
        kept[agent] = [release, 0, t0]          # seen behind for the first time: its first wait starts
        with area("quiet"):
            kv_set(UPDATE_RETRIES, json.dumps(kept))
    _, tries, since = kept[agent]
    since = max(since, (up["requested"] or 0) if up else 0, (up["finished"] or 0) if up else 0)
    if tries >= UPDATE_RETRY_MOST or t0 - since < min(UPDATE_RETRY_FIRST * 2 ** tries, UPDATE_RETRY_LONGEST) or \
            git_kit("cat-file", "-e", f"{rev}^{{commit}}")[0] != 0 or \
            git_kit("merge-base", "--is-ancestor", rev, desired)[0] != 0 or server_refused(agent, desired):
        return
    kept[agent] = [release, tries + 1, t0]
    with area("quiet"):
        kv_set(UPDATE_RETRIES, json.dumps(kept))
    request_update(agent, desired)


def record_status(agent, data):
    """Store one status report and move a requested update forward. Returns the hub's answer to the helper."""
    desired = kit_revision()
    data, released = dict(data), False
    check, verify = data.pop("check", None), data.pop("verify", None)
    if check and any(i.get("kind") == "account" and i.get("state") == CHECKING for i in verify or []):
        # D12: the first report of a check whose account item runs long. The check stays requested, and no clock
        # ends it: the report that follows does (the helper sends it when the item is done).
        if q1("SELECT 1 FROM machine_checks WHERE id=? AND agent=? AND state='requested'", (check, agent)):
            kv_set(CHECK_RUNNING + str(check), agent)
    elif check and q1("SELECT 1 FROM machine_checks WHERE id=? AND agent=? AND state='requested'", (check, agent)):
        items = verify_merge(agent, verify or [], data)          # owner API 1.9: the setup check of this report
        q("UPDATE machine_checks SET state='completed', completed=?, detail=NULL, verify=?, revision=? "
          "WHERE id=? AND agent=? AND state='requested'", (now(), json.dumps(items), data.get("revision"), check, agent))
        # W1 of the fourth review: this check's own probe job, and no newer check's; a check from before that mark
        # ends each open one, as before
        probe = kv_get(CHECK_PROBE + str(check))
        if probe and str(probe).isdigit():
            q("UPDATE jobs SET finished=COALESCE(finished,?) WHERE id=? AND agent=? AND kind='probe'",
              (now(), int(probe), agent))
        else:
            q("UPDATE jobs SET finished=COALESCE(finished,?) WHERE agent=? AND kind='probe' AND finished IS NULL",
              (now(), agent))
        for mark in CHECK_MARKS:
            kv_set(mark + str(check), None)
    elif not check:
        # D12: a report with no check, from a helper whose check ran: it no longer runs (the helper started again,
        # or its last report did not arrive), so settle_checks answers it as any check
        for c in q("SELECT id FROM machine_checks WHERE agent=? AND state='requested'", (agent,)):
            kv_set(CHECK_RUNNING + str(c["id"]), None)
    # D21: a check that the hub asked itself goes out once a report of this helper holds the settings that it is for.
    # Only the owner's and the manager's writes ask for one (account_check_due): no report, and no check's own
    # result, ever asks for a check.
    for c in q("SELECT id FROM machine_checks WHERE agent=? AND state='requested'", (agent,)):
        after, queued = kv_get(CHECK_AFTER + str(c["id"])), kv_get(CHECK_QUEUED + str(c["id"]))
        if not (after or queued) or after and not check_holds(agent, data.get("revision"), desired):
            continue
        if server_check_out(agent):         # D27: its model server checks one agent at a time
            if after:
                kv_set(CHECK_AFTER + str(c["id"]), None)
                kv_set(CHECK_QUEUED + str(c["id"]), agent)      # its settings hold: it waits for its turn only
            continue
        kv_set(CHECK_AFTER + str(c["id"]), None)
        kv_set(CHECK_QUEUED + str(c["id"]), None)
        q("UPDATE machine_checks SET requested=? WHERE id=?", (now(), c["id"]))     # its CHECK_WAIT counts now
        send_machine_check(agent, c["id"])
    old = q1("SELECT data FROM machine_status WHERE agent=?", (agent,))
    with area("state" if not old or said(json.loads(old["data"])) != said(data) else "activity"):
        q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?) "
          "ON CONFLICT(agent) DO UPDATE SET data=excluded.data, reported=excluded.reported", (agent, json.dumps(data), now()))
    vault_read_missing(agent, data)     # C11: a read key that starts to be missing is told to the manager once
    keep_first_store(agent)             # C9: a machine's first key comes from its reports before its first session
    end_signed_in_waits(agent)          # a sign-in this report says is made is over, whatever is still waiting for it
    if agent == manager_name():
        manager_flag_update(now())      # the banner follows the manager's own report at once (live_changes)
    # The new runtime is loaded, nothing of the previous runtime's session is left, and a session of the new runtime
    # runs (manager_bound is not null). From now on only that session can read the manager's messages, and a question
    # on its screen, a failed start or a usage limit shows as for any manager session.
    if manager_held(agent) and data.get("manager_bound") is not None and not data.get("other_runtime_windows") and \
            (data.get("runtime") or {}).get("name") == agents()[agent].get("runtime"):
        # The end of the hold, the hand-over and its notice commit together: a hub that stops between them would end
        # the hold and lose the hand-over.
        t0 = now()
        with transaction():
            # what the helper's lists name, and every read that is still open (open_reads), one that an older hub's
            # press left too: read by a turn that stopped, so unread again, in their own order
            back = {i: r["read_at"] for i in handover_ids(agent, data.get("manager_handover"))
                    for r in read_rows("SELECT read_at FROM events WHERE id=?", (i,))}
            back.update(reads_waiting(agent, open_reads(agent).values()))
            handled = handled_elsewhere(agent, data.get("manager_handover"), back)
            hand_back(agent, back, t0)
            if handled:
                event_rows([(agent, "say", filed_under(agent, "say", None), handled_notice(agent, handled), None)], t0)
            open_reads_rows(agent, {})
            kv_set_rows("switching:" + agent, None)             # its held messages go on
            kv_set_rows("switched:" + agent, str(t0))           # and its silence counts from now (switch_ended)
        released = True                             # the helper forgets the hand-over (handover_done)
        log(agent, "the manager session of its new runtime runs; its messages are delivered again")
    return_reads(agent)
    # **A machine's first report that is behind the hub is asked to follow.** apply_team asks the machines that have
    # reported, so a helper that loaded team.json before a change of it, and reports for the first time after it, was
    # asked by nobody: it kept the settings that it loaded, the hub waited for the new ones (settings_pending), and no
    # session of its agent started until the file changed again. The fourth agent of a new fleet stood so for ten
    # minutes on 13 November 2026, with the owner's message unread: the hub gave it the desktop of its Mac by default
    # one second before its first report. Only a first report, and only a commit that the hub's own revision has in
    # its history: a later report meets the request that apply_team made, and a commit that the hub does not know can
    # be a later one (contains_revision).
    first = data.get("revision")
    if not old and desired and isinstance(first, str) and REVISION.match(first) and first != desired and \
            git_kit("cat-file", "-e", f"{first}^{{commit}}")[0] == 0 and not same_code(first, desired) and \
            git_kit("merge-base", "--is-ancestor", first, desired)[0] == 0:
        request_update(agent, desired)
        log(agent, f"its first report is behind the hub at {first[:12]}; it is asked to follow to {desired[:12]}")
    up = q1("SELECT * FROM machine_updates WHERE agent=?", (agent,))
    if up and up["state"] in ("requested", "waiting_idle", "updating", "failed"):
        target, rev = up["desired"] or desired, data.get("revision")
        state = data["update"]["state"]
        # A machine that runs the hub's own code, or a later commit, has the update: on the hub machine the checkout
        # is the hub's, which can commit again before that machine's helper reports. That holds also after a failed
        # update, for example when the owner restarted the helper by hand as its failure text says.
        if same_code(rev, target) or same_code(rev, desired) or contains_revision(rev, target):
            q("UPDATE machine_updates SET state='current', detail=NULL, finished=? WHERE agent=?", (now(), agent))
            log(agent, f"runs the requested revision {target[:12]}")
        elif state in ("waiting_idle", "updating") or state == "failed" and up["state"] != "failed":
            # A helper takes an update only from a request, so a step that it reports is the request that stands,
            # also after a failure: a report of the earlier failure can come between a new request and the helper's
            # update event, and the row must not stay at that failure while the helper updates.
            q("UPDATE machine_updates SET state=?, detail=?, started=CASE WHEN ?='updating' AND started IS NULL "
              "THEN ? ELSE started END, finished=CASE WHEN ?='failed' THEN ? ELSE finished END WHERE agent=?",
              (state, data["update"]["detail"], state, now(), state, now(), agent))
        elif state is None and up["state"] in ("waiting_idle", "updating") and isinstance(rev, str) and \
                REVISION.match(rev) and git_kit("cat-file", "-e", f"{rev}^{{commit}}")[0] == 0:
            # The helper that took the request is gone (a restart or a reboot before its checkout moved), and the
            # process that reports now has none in hand: the request stands again, and this answer asks it again.
            # A commit that the hub does not have yet can hold the update (contains_revision fetches it): it waits.
            q("UPDATE machine_updates SET state='requested', detail=NULL, started=NULL WHERE agent=?", (agent,))
            log(agent, f"its helper started again before its update ended; it is asked again for {target[:12]}")
    # a machine that slept took the commit that brings it the new release keys, or waits there for the others of its Mac
    # (request_update's UPDATE_STEP): it goes on by itself, asked at its report, and nobody has to press anything
    if desired and kv_get(UPDATE_STEP + agent) and \
            not q1("SELECT 1 FROM machine_updates WHERE agent=? AND state<>'current'", (agent,)):
        request_update(agent, desired)
    retry_update(agent, data.get("revision"), desired)
    up = q1("SELECT * FROM machine_updates WHERE agent=?", (agent,))
    # The manager's helper too: its kit update is a worker's (request_update), so a release, a change of its own
    # settings and the owner's own button all reach it the same way.
    requested = bool(up and up["state"] in ("requested", "waiting_idle"))
    answer = {"desired_revision": (up["desired"] if requested and up["desired"] else desired), "update_requested": requested}
    head = config_head()            # P1: the hub's own tip now, beside the revision of the 30 s reading
    if head:
        answer[CONFIG_HEAD] = machine_commit(head, "agent", agent)
    # **The standing session cannot be told that a tool is new**, so its helper starts it again (restart_for_tools).
    # Only when this hub served that session its list: before that there is nothing to compare, and a session that
    # has not asked yet will get the current one anyway.
    if agents()[agent].get("role") == "manager":
        served = kv_get("tools:" + agent)
        answer["manager_tools_changed"] = bool(served) and served != tool_contract(agent)
    if data.get("manager_handover"):
        # The helper forgets its hand-over when nothing needs it any more: this report ended the switch with it, or no
        # switch of this manager is open, so that no end of a switch would use it.
        answer["handover_done"] = released or not manager_held(agent)
    return answer


