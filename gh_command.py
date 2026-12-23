#!/usr/bin/env python3
"""gh in a task session: the program that the helper's gh wrapper (fleet.ensure_gh_shim) starts, and the one copy of the
rules by which a session's GitHub tokens are read (session_tokens) and one is chosen for a call of gh (gh_token).

    python3 -I -S gh_command.py <gh arguments>

fleet.py takes these names from here, for `fleet.py gh`, git's credential helper and its own reads, so the rules cannot
differ between the two. It is a file of its own because Python compiles a program's main file again at each start and
keeps no compiled copy of it: a start of fleet.py took 81 MB and 0.8 s of processor time for each gh of each session.
So this file stays small, imports the standard library only, and never fleet.py or lifecycle.py.
"""
import json
import os
import re
import shutil
import sys

# What a GitHub token looks like. It is lifecycle.GITHUB_TOKEN, which this file does not import for its size (above) and
# lifecycle.py cannot take from here (the browser copy of an older root helper has no gh_command.py):
# test_github_cli holds the two equal.
GITHUB_TOKEN = re.compile(r"[A-Za-z0-9_.-]{20,4096}")


def session_tokens(environ):
    """(tokens, first) of a task session: its GitHub tokens, {repo: token}, from the file that FLEET_GIT_TOKENS_FILE
    names, which the helper renews before they end (tokens_file, Helper.renew_tokens), and from FLEET_GIT_TOKENS of the
    start only when there is no readable file (a session of an older helper, a file that went); tokens is None for a
    value that is no JSON object. first: the file's token of the first group, which was GH_TOKEN at the start, or
    None."""
    data, path = None, environ.get("FLEET_GIT_TOKENS_FILE")
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = None
    if isinstance(data, dict) and isinstance(data.get("tokens"), dict):
        first = data.get("first")
        return data["tokens"], first if isinstance(first, str) and GITHUB_TOKEN.fullmatch(first) else None
    try:
        tokens = json.loads(environ.get("FLEET_GIT_TOKENS") or "{}")
    except ValueError:
        return None, None
    return (tokens if isinstance(tokens, dict) else None), None


def gh_shim_folder():
    """The folder of the helper's gh shim (ensure_gh_shim), its own in ~/.local/bin, which no Mac box writes
    (MAC_NO_WRITE): only a session whose tokens the helper renews has it on its PATH (integration_env)."""
    return os.path.join(os.path.expanduser("~"), ".local", "bin", "fleet-gh")


# gh with the token of the repository that a call is for. A session's GH_TOKEN is the token of its first group of
# repositories only (integration_env: the highest access first), because GitHub makes one App token for one level, and
# gh takes one token. Until 19 November 2026 the start said of the other repositories "use git only". On that day an
# agent with 2 repositories at deploy and 164 at write released from one of the 164: gh answered 404 for the build
# run, and the agent and a second one reported that they could not read the run or the tag, though that repository's
# own token reads both (hub.github_permissions). The tokens of every group are in FLEET_GIT_TOKENS already, for git.
GH_REPO_VALUE = re.compile(r"(?:https://github\.com/|git@github\.com:|github\.com/)?"
                           r"([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?/?")
GH_API_REPO = re.compile(r"(?:https://api\.github\.com)?/?repos/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)(?:[/?].*)?")


# The options of `gh api` that take a value: the word after one is that value, and no path of the call.
GH_API_VALUES = frozenset(("-H", "--header", "-f", "--raw-field", "-F", "--field", "-X", "--method", "--input", "-q",
                           "--jq", "-t", "--template", "--hostname", "--cache", "-p", "--preview"))


def gh_repo(words, environ, origin):
    """The repository that a gh call is for, in lower case, or None. In this order: the value of -R or --repo; for
    `gh api`, its first word that is a repos/<owner>/<name> path and no value of an option (gh itself takes a path as
    it is, whatever GH_REPO says); for `gh repo <command> <owner>/<name>`, that word; GH_REPO; the origin of the git
    repository that the call runs in (origin: a function that gives that address or None, asked only when nothing
    else names one). A word counts as a repository only in the form of one, so the value of another option that
    starts with -R (--notes "-Removed ...") names nothing, and the words after it are still read."""
    def repo(value):
        m = GH_REPO_VALUE.fullmatch((value or "").strip())
        return m.group(1).lower() if m else None
    for i, word in enumerate(words):
        if word in ("-R", "--repo"):
            named = repo(words[i + 1]) if i + 1 < len(words) else None
        elif word.startswith("--repo="):
            named = repo(word[len("--repo="):])
        elif word.startswith("-R") and len(word) > 2:
            named = repo(word[2:].lstrip("="))
        else:
            continue
        if named:
            return named
    if words[:1] == ["api"]:
        for i, word in enumerate(words[1:], 1):
            m = None if words[i - 1] in GH_API_VALUES else GH_API_REPO.fullmatch(word)
            if m:
                return m.group(1).lower()
    if words[:1] == ["repo"] and len(words) > 2 and not words[2].startswith("-") and repo(words[2]):
        return repo(words[2])           # only the word after the command: a later one can be an option's value
    return repo(environ.get("GH_REPO")) or repo(origin())


def gh_origin():
    """The address of origin in the git repository of the current folder, or None."""
    import subprocess       # here: only a call that names no repository needs it, and each start pays for its imports
    try:
        r = subprocess.run(["git", "remote", "get-url", "origin"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() or None if r.returncode == 0 else None


def gh_token(words, environ, origin=gh_origin):
    """(token, repository) for a gh call: the session's token for the repository that the call is for (gh_repo), from
    the file that the helper renews, else from FLEET_GIT_TOKENS (session_tokens), and that repository. The token is
    None for no repository, for one that the session does not hold, and for a value that is no token; the repository
    is None when the call names none or the session has no tokens at all."""
    tokens, _ = session_tokens(environ)
    repo = gh_repo(words, environ, origin) if isinstance(tokens, dict) and tokens else None
    token = tokens.get(repo) if repo else None
    return (token if isinstance(token, str) and GITHUB_TOKEN.fullmatch(token) else None), repo


def cmd_gh(words):
    """gh <gh arguments>: gh itself, with the session's token for the repository that the call is for in
    GH_TOKEN (gh_token); for a call for no repository (gh api graphql), the renewed token of the first group, which
    was GH_TOKEN at the start (session_tokens); else gh as the session has it, and one line on stderr when the call is
    for a repository that the session holds no token for, so that a 404 of gh has its reason beside it. The token goes
    to gh's own process and nowhere else: nothing here prints it. The GitHub MCP server keeps GH_TOKEN of the start,
    which ends after its hour: only this command and git's credential helper read the renewed tokens. Plain gh is this
    command where the helper's shim (ensure_gh_shim) is first on the PATH: gh is the first one on the PATH that is not
    the shim, and its PATH has no shim folder, so this command never runs itself again."""
    folder = os.path.realpath(gh_shim_folder())
    shim = os.path.realpath(os.path.join(folder, "gh"))
    folders = [f for f in os.environ.get("PATH", os.defpath).split(os.pathsep) if os.path.realpath(f) != folder]
    os.environ["PATH"] = os.pathsep.join(folders)
    program = next((p for p in (shutil.which("gh", path=f) for f in folders) if p and os.path.realpath(p) != shim),
                   None)
    if not program:
        print("fleet: gh is not on this machine's PATH", file=sys.stderr)
        sys.exit(1)
    token, repo = gh_token(words, os.environ)
    if not token and not repo:
        token = session_tokens(os.environ)[1]
    if token:
        os.environ["GH_TOKEN"] = token
    elif repo:
        print(f"fleet.py gh: this session holds no token for {repo} (its repositories are in FLEET_REPOS), so gh "
              f"runs with GH_TOKEN as it is.", file=sys.stderr, flush=True)
    os.execv(program, ["gh", *words])


if __name__ == "__main__":
    cmd_gh(sys.argv[1:])        # every word is gh's own, also one that starts with "-"
