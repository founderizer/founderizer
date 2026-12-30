# hub/team_changes.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the one
# namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds grantable resources;
# the manager's team changes.

import collections, datetime, google, hashlib, json, lifecycle, re, refusal_words, threading, unicodedata, urllib.error
import urllib.parse, urllib.request


# ---------------------------------------------------------------- Grantable resources (owner feature resource_grants)
# What a duty can need, as the owner already holds it. A resource is one such thing, and its id is "<kind>:<what>":
#   secret:bws://<uuid>   a login or an API key of the catalog (logins): use, or read for an API key
#   repo:<owner>/<name>   a GitHub repository, through the hub's GitHub App: read or write
#   drive:<account>       Google Drive of one of the owner's accounts; gmail:<account>  its Gmail
#   tool:<name>           an MCP server of team.json or a tool of Fleet's catalog, which an agent has or has not
# target:<name> was a kind too, until Targets left the hub (the owner, 24 October 2026): validate_resources reads an
# entry of it that a running fleet still has as it is, and it gives nothing.
#
# The grant is the authorization (the owner, 17 October 2026: "I dont want to preapprove sending emails or deploying
# to production! If I grant access to a repo/database/system/server is for the relevant agent to take full
# responsability"). So an agent that holds a resource may do what that credential allows, customer mail and a
# production deployment included, and no action of this feature asks the owner a second time. The owner's two controls
# are the level, which is part of what he grants, and the record: every grant is a commit of team.json, a row of
# resource_grants and a line of the hub's log, and the owner takes any of it back in one step.
# The levels of each kind run from the lowest to the highest, so a policy's max can be compared.
GRANT_WHY_MAX = 300          # the manager's own line about one grant, in the owner's record of it
# A grant's level in that line, where the level's own name is no plain word for him
GRANT_LEVEL_WORDS = {"deploy": "write and deploy", "write_shared": "write, shared files too"}
# DevOps plan C4: a server through the door ("the door and server access"). patch (the owner, 17 November 2026, the
# fleet's own servers through the door): the level of a machine of the fleet, a server that runs agents or the hub. Its
# holder runs the fixed root forms there and reads why it failed (`ops <server> health`), and has no command, file or
# script of its own there, because root on such a server opens every agent's keys. The owner's app records it for the
# one agent that holds all of them (fleet_view), also on that agent's own server.
SERVER_LEVELS = ("read", "patch", "fix")
SERVER_HOST = re.compile(r"[a-z0-9][a-z0-9.-]{0,62}")     # a host's name, as Tailscale and the door's access file give it
RESOURCE_LEVELS = {"secret": ("use", "read"), "repo": REPO_ACCESS, "drive": GOOGLE_LEVELS["drive"],
                   "gmail": GOOGLE_LEVELS["gmail"], "tool": ("use",), "server": SERVER_LEVELS}
# What each kind is, in one word for a sentence, and the heading of its group on the owner's Access page.
RESOURCE_WORDS = {"secret": "secret", "repo": "GitHub repository", "drive": "Google Drive", "gmail": "Gmail",
                  "tool": "MCP server", "server": "server"}
RESOURCE_TITLES = {"secret": "Data sources and deploy routes", "repo": "Repositories", "drive": "Drive accounts",
                   "gmail": "Mail accounts", "tool": "MCP servers", "server": "Servers"}
# What a duty uses each kind for, for the owner's Access page.
RESOURCE_NEEDS = {"secret": "a data source or a deploy route", "repo": "a repository to change",
                  "drive": "files", "gmail": "a mail account", "tool": "an MCP server",
                  "server": "a server to read or fix through the door"}
RESOURCE_AUDIENCE = "workers"       # a policy's "to": its one audience, any worker or lead
RESOURCE_LIMIT = 1024               # entries of team.json "resources", their {"owner": true} ones included (pool_default)
RESOURCE_HISTORY = 10               # grants of one resource that GET /ui/resources carries

# ---------------------------------------------------- Onboarding contract (activation brief 1.2 and 1.4, item T-A0)
# Two grants that later pieces give, written down before them so that each piece checks the same names, and both shut:
#   tool:<name>:read     an MCP server's read-only tools, through a hub boundary (brief 1.2). It is no level of
#                        RESOURCE_LEVELS["tool"], which stays ("use",): every generic path (grant_check, needs_level,
#                        a card, the pool, GET /ui/resources) refuses or leaves out "read", as a hub of before does. A
#                        hold of it is the agent's "tool_reads" of team.json, never its "tools", and it is given only
#                        while tool_read_refusal says None: the hub's wall is open (TOOL_READ_SHIPPED, which the proxy's
#                        piece opens), the agent's helper says TOOL_READ among its features, and the agent's session can
#                        never get the tool's credential. The hold counts only with the connection that it was given on:
#                        the hub keeps the agent's name with that sign-in (github.mcp_grant_read), so a Disconnect or a
#                        new sign-in ends it, and mcp_reader is the one place that says who reads now. An older hub
#                        refuses the field and the level, an older helper never says the feature, so nothing of before
#                        turns a read into a use.
#   microsoft:<account>  a Microsoft 365 account, read, write or send, as gmail:<account> (brief 1.4). Its <account> is
#                        "<tid>.<oid>", the tenant and the object id of the account's ID token, two GUIDs in lower case:
#                        never an email or a UPN, which change and can be reused. A personal account has the consumers
#                        tenant. It is no kind of RESOURCE_LEVELS yet (the owner's Access page lists those kinds), and
#                        every grant of it is refused while MICROSOFT_SHIPPED is False (microsoft_refusal).
# The two walls are opened each by one commit of the piece that serves them (T-M1, T-MS1), never by a word or a setting.
TOOL_READ = "tool_read"             # the helper feature (machine_status features) and the hub's owner feature
TOOL_READ_LEVEL = "read"            # the level of tool:<name>:read, beside RESOURCE_LEVELS["tool"]
TOOL_READ_SHIPPED = False
MICROSOFT = "microsoft"             # the kind of microsoft:<account>, and the hub's owner feature of Microsoft 365
MICROSOFT_LEVELS = ("read", "write", "send")        # from the lowest to the highest, as GOOGLE_LEVELS["gmail"]
MICROSOFT_SERVICES = ("outlook_mail", "outlook_calendar", "onedrive", "sharepoint")
MICROSOFT_ACCOUNT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\."
                               r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
MICROSOFT_SHIPPED = False


def tool_read_open():
    """True only while this hub gives read-only tools (TOOL_READ_SHIPPED): ui_features names TOOL_READ then."""
    return TOOL_READ_SHIPPED


def tool_read_refusal(agent, tool, team=None):
    """Why `agent` may not hold tool:<tool>:read now, in words for the owner and the manager, or None when it may.
    Fail-closed in this order: the hub's wall; a tool of the team; a worker or a lead; its helper's word TOOL_READ
    (helper_features, silence is no); and a credential that its session never gets: a tool whose credential is a key
    of the catalog (resource_uses "key") reaches the session of an agent whose Shell box is on, so such an agent never
    holds it at read (brief 1.2); the proxy's piece narrows the rest further."""
    team = TEAM if team is None else team
    if not tool_read_open():
        return "This hub does not give an MCP server's read-only tools yet: give it at use, or not at all."
    if tool not in tool_catalog(team):
        return f"{tool} is no MCP server of this team."
    a = (team.get("agents") or {}).get(agent)
    if not isinstance(a, dict) or a.get("role") not in ("worker", "lead"):
        return f"{agent} is no worker or lead of this team: only a worker or a lead holds a tool."
    if TOOL_READ not in helper_features(agent):
        return f"The machine of {agent} does not say {TOOL_READ} yet: it updates itself, then the grant can go."
    a_shell_on = not (isinstance(a.get("can"), list) and "shell" not in a["can"])
    if resource_uses("tool", tool, team)[1] == "key" and a_shell_on:
        return (f"The key of {tool} would reach the sessions of {agent}, whose Shell box is on, so a read-only grant "
                f"would hold nothing back: give it at use, or turn the Shell box off.")
    return None


def microsoft_open():
    """True only while this hub serves Microsoft 365 (MICROSOFT_SHIPPED): ui_features names MICROSOFT then."""
    return MICROSOFT_SHIPPED


def microsoft_refusal(agent, account, level):
    """Why `agent` may not hold microsoft:<account> at `level` now, or None when it may. While the wall is shut, every
    grant; then a well-formed account (MICROSOFT_ACCOUNT, never an email) and a level of MICROSOFT_LEVELS."""
    if not microsoft_open():
        return "Microsoft 365 isn’t available in Founderizer yet."
    if not isinstance(account, str) or not MICROSOFT_ACCOUNT.fullmatch(account):
        return "Enter the Microsoft 365 organization ID and user ID in lowercase, separated by a period."
    if level not in MICROSOFT_LEVELS:
        return f"Choose one of these access levels for the Microsoft 365 account: {', '.join(MICROSOFT_LEVELS)}."
    return None


def resource_pool():
    """team.json "resources" (owner feature resource_grants): what the owner says about each thing it already holds, by
    id. {"max", "to"}: the manager may hand it out, up to that level, to any worker or lead; {"owner": true}: only the
    owner gives it. What counts for an id is resource_standing, whose default covers an id with no entry."""
    return TEAM.get("resources") or {}


# The default of every resource (owner feature pool_default; the owner, 24 November 2026: "I think the manager should be
# able to do that!" and "yes, the goal is to minimize Needs you cards!"): the manager may give each resource that the
# fleet holds, up to the default's top (DEFAULT_TOP), to any worker or lead, and the owner's entry only narrows it. What the fleet
# itself runs on stays the owner's by this list, never by a guess (resource_kept): a secret whose variable is one of
# Fleet's own keys (lifecycle.FLEET_KEYS: GH_TOKEN and the catalog tools' own keys), a secret that an account names
# (account_secrets), one of the product's own repositories (door_targets.VENDOR_REPOS), and a server, which the owner's
# app gives by its Tailscale tag. The vault's own keys, the release and tester signers and the owner's access keys are
# files and Keychain items, never secrets of the catalog, so no grant reaches them.
RESOURCE_KEPT = {"fleet": "the fleet runs on it, so only the owner gives it",
                 # a commit target of the door (an Operator commits to it through the door): any level of the owner's
                 # own opens it at that level
                 "door_target": "the door checks each commit to it, so only the owner gives it, with their own level",
                 "owner": "the owner keeps it, so only the owner gives it",
                 # the product's own private source (product_source): in no default, ever
                 "source": "it is the product's own private source, which developer agents get through the agents' "
                           "own GitHub App, so only the owner gives it",
                 # a key whose value moves money, as the central vault reads it (vault.py MONEY_KEYS; the supervisor's
                 # decision of 24 November 2026: RULES.md keeps money with the owner): kept like their "Only you", which
                 # their own level on its row opens
                 "money": "it moves money, so only the owner gives it",
                 # an OAuth app of a code host gives the owner's own user token: write to every repository of the
                 # account, which the default gives at read only (DEFAULT_TOP)
                 "code": "it reaches the owner's own repositories at the owner's own level, so only the owner gives it",
                 # an OAuth app of a cloud, hosting or DNS provider reaches the owner's servers, deployments and domains
                 "cloud": "it reaches the owner's servers, deployments, databases or domains at the owner's own level, so "
                          "only the owner gives it",
                 # an OAuth app that the owner connected with an administrator's scope (ADMIN_SCOPE)
                 "admin": "it was connected with an administrator's scope over a whole organization, so only the owner "
                          "gives it",
                 # a hosted MCP gateway that reaches the owner's other accounts through their connections there
                 "gateway": "it reaches the owner's other accounts through their connections there, so only the owner "
                            "gives it",
                 # a secrets manager's OAuth app (KEPT_APP_HOSTS)
                 "secrets": "it reads the owner's secrets at the owner's own level, so only the owner gives it"}
# An MCP server with an OAuth sign-in is in the default too since 26 November 2026 (the owner: "it should be the same
# for apps and other resources!", the supervisor's yes): it acts as one of the owner's own accounts, so one that can
# send as the owner (a mail or an automation app) gives its holder what Gmail send would (VAULT.md limit 32). The
# owner's "Only you" on its row keeps such an app.


# The default's top of the two kinds that act outward: a repository up to read (the supervisor's decision of 26 November
# 2026, after the Door area's read A4); a Gmail up to write, drafts and labels, no send (the supervisor's choice (B) of
# 24 November 2026). A write token pushes a branch, a tag or a commit, and the repository's existing jobs run that code
# beside their secrets and runners: GitHub Actions on a push, a tag or a pull request, Dependabot with its own secrets,
# and builders and servers that the fleet's GitHub App cannot see (Vercel, Netlify, Argo CD, a deploy key). No read
# of the App can show that none of them is there, so a repository's write and deploy, and a Gmail's send, come only
# with the owner's own level on its row, which opens it for the manager in one choice: VAULT.md limit 32. A repository
# that the door made keeps new-projects plan N3 (grant_check): its workflow files go through the door.
DEFAULT_TOP = {"repo": "read", "gmail": "write"}


def default_top(kind):
    """The default's top level of a kind (DEFAULT_TOP, else the kind's own top)."""
    return DEFAULT_TOP.get(kind) or RESOURCE_LEVELS[kind][-1]


# The OAuth apps that the default keeps the owner's (the Door area's read and the supervisor's choice of 26 November
# 2026): a session gets the app's access token itself (lifecycle.mcp_variable), so it reaches the provider's whole API
# with the token's scopes, and the app's own tools do not bound it. A payment, exchange or broker app moves money; a
# code host's app gives the owner's own user token, with write to each repository of the account, around the read
# default and the door; a cloud, hosting or DNS app reaches their servers, deployments and domains. One list, a host
# and its subdomains, read from what the hub wrote itself: the app's url in team.json, and the issuer and the token
# endpoint that its connection named at Connect (ui_mcp_finish), so an app that signs in through GitHub is a code
# host's app at any url. An app at another host is in the default (VAULT.md limit 32 names the rest that stays a
# risk: a code host at a company's own host, a gateway that the list does not name, a mail app).
KEPT_APP_HOSTS = {
    "money": ("stripe.com", "paypal.com", "squareup.com", "square.com", "adyen.com", "mollie.com",
              "braintreegateway.com", "checkout.com", "gocardless.com", "wise.com", "revolut.com", "paddle.com",
              "lemonsqueezy.com", "razorpay.com", "plaid.com", "coinbase.com", "kraken.com", "binance.com",
              "alpaca.markets", "robinhood.com", "interactivebrokers.com", "ibkr.com", "schwabapi.com", "mercury.com",
              "ramp.com", "brex.com", "gemini.com", "okx.com", "shopify.com"),
    "code": ("github.com", "githubcopilot.com", "githubusercontent.com", "ghe.com", "gitlab.com", "bitbucket.org",
             "visualstudio.com", "codeberg.org", "huggingface.co", "npmjs.com", "npmjs.org", "pypi.org", "docker.com"),
    # a secrets manager's app reads each secret of the owner's there
    "secrets": ("doppler.com", "infisical.com", "1password.com"),
    "cloud": ("amazonaws.com", "aws.amazon.com", "googleapis.com", "cloud.google.com", "azure.com", "hetzner.com",
              "hetzner.cloud", "digitalocean.com", "vultr.com", "linode.com", "akamai.com", "ovh.com", "ovhcloud.com",
              "scaleway.com", "oraclecloud.com", "cloudflare.com", "vercel.com", "netlify.com", "fly.io", "render.com",
              "railway.app", "railway.com", "heroku.com", "supabase.com", "neon.tech", "namecheap.com",
              "godaddy.com", "porkbun.com", "gandi.net", "dnsimple.com", "name.com", "dynadot.com"),
    # a hosted gateway whose one app reaches GitHub, Stripe and the rest through the owner's connections there
    "gateway": ("zapier.com", "composio.dev", "composio.io", "pipedream.net", "pipedream.com", "smithery.ai", "make.com",
                "n8n.cloud", "arcade.dev", "klavis.ai", "merge.dev")}
# The form of an access token that names its provider (ui_mcp_finish keeps it as the connection's token_kind): an app
# whose own authorization server passes GitHub's or Stripe's token back is that provider's app at any host.
ACCESS_TOKEN_KINDS = (("code", ("gho_", "ghu_", "ghp_", "ghs_", "github_pat_")), ("money", ("sk_live_", "rk_live_")))
# An administrator's scope, or a scope over a whole organization, that the connection holds: the word admin of its
# own (Slack's admin.users:write, GitHub's admin:org, Google Workspace's .../auth/admin.directory.user), Microsoft's
# tenant-wide scopes (each scope of its directory, roles, applications, policies, domains, audit log, groups, Teams
# channel messages, reports and security events, User.Read.All, and each
# .ReadWrite.All, .FullControl.All and .Manage.All, such as Directory.ReadWrite.All and Sites.FullControl.All, but not
# a one-user reader such as Files.Read.All or User.ReadBasic.All) and its .default, which names every permission of the
# app's registration, Atlassian's manage: scopes (manage:jira-configuration) and Okta's okta.<thing>.manage (the
# coordinator's validator, 26 November 2026). Such an app reaches a whole organization.
ADMIN_SCOPE = re.compile(r"(?:^|[^A-Za-z0-9])admin(?:$|[^A-Za-z0-9])"
                         r"|(?:^|/)(?:Directory|RoleManagement|Application|Policy|Domain|Organization|AuditLog|Group"
                         r"|GroupMember|ChannelMessage|Reports|SecurityEvents)\.|(?:^|/)User\.Read\.All$"
                         r"|\.(?:ReadWrite|FullControl|Manage)\.All$|(?:^|/)\.default$"
                         r"|(?:^|[^A-Za-z0-9])manage:|^okta\.[A-Za-z]+\.manage$", re.IGNORECASE)


def kept_app_host(url):
    """The RESOURCE_KEPT key of a url at one of KEPT_APP_HOSTS (its host, or a subdomain of it), or None."""
    import urllib.parse
    try:
        host = (urllib.parse.urlsplit(str(url or "")).hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    try:            # an issuer or an endpoint from a server's own metadata can be Unicode: IDNA's own form, as DNS reads it
        host = host.encode("idna").decode("ascii").lower() if not host.isascii() else host
    except UnicodeError:
        return None
    for why, hosts in KEPT_APP_HOSTS.items():
        if any(host == h or host.endswith("." + h) for h in hosts):
            return why
    return None


def kept_app(name, team):
    """The RESOURCE_KEPT key of an OAuth app that stays the owner's, or None: by the form of the access token that its
    Connect got (ACCESS_TOKEN_KINDS), by the host of its url, of the issuer or of the token endpoint of its
    connection (KEPT_APP_HOSTS), else "admin" when its connection holds an administrator's scope (ADMIN_SCOPE); "owner"
    while the hub cannot read its file of connections. An app that is not connected yet is judged by its url alone; its
    Connect writes the rest, and a hold that the default gave before it gets no token once the app is kept
    (mcp_hold_kept)."""
    app = tool_catalog(team).get(name) or {}
    if app.get("auth") != "oauth":
        return None
    saved, bad = mcp_saved()
    if bad:
        return "owner"          # the hub cannot read what its Connect wrote: kept until it can (the Door area's S1)
    conn = mcp_connection(saved, name) or {}
    seen = conn.get("token_kind") or dict(MCP.get("kinds") or {}).get(name)
    if seen in KEPT_APP_HOSTS:
        return seen         # its token's own form (ACCESS_TOKEN_KINDS), whatever host gave it, also one that a session's
        # hand-out saw for a connection from before the Connect kept it
    for url in (app.get("url"), conn.get("issuer"), conn.get("token_endpoint")):
        why = kept_app_host(url)
        if why:
            return why
    if any(isinstance(scope, str) and ADMIN_SCOPE.search(scope) for scope in conn.get("scopes") or []):
        return "admin"
    return None


def token_kind(access):
    """The KEPT_APP_HOSTS key that an access token's own form names (ACCESS_TOKEN_KINDS), or None."""
    for why, heads in ACCESS_TOKEN_KINDS:
        if isinstance(access, str) and access.startswith(heads):
            return why
    return None


def mcp_hold_kept(agent, name):
    """Why a session of this agent gets no access token of this OAuth app now, or None: the app is the owner's to give
    (resource_kept), and this agent's hold of it was no grant of the owner's (owner_gave), so a hold that the default
    gave before the app's Connect showed whose account it reaches, or before a new Connect, scope or address, gives no
    token (the Door area's read, M1)."""
    why = resource_kept(f"tool:{name}")
    if why and not owner_gave(agent, name):
        return f"it is the owner's to give ({RESOURCE_KEPT[why]}), and the owner did not give it to this agent"
    return None


def kept_word(why):
    """The `kept` that the owner's page and the manager read: a key or an app that moves money, the product's private
    source, and an app of a code, cloud, DNS or gateway host or with an administrator's scope (kept_app), are kept as
    the owner's."""
    return "owner" if why in ("money", "source", "code", "cloud", "admin", "gateway", "secrets", "door_target") else why


def vault_unpooled():
    """The references that the central vault's last ok status names as taken out of its pool (an unpool, or a key that
    moves money that came into a pooled value), in lower case: empty while the hub has read no such status."""
    with CENTRAL_LOCK:
        status = CENTRAL.get("status")
    refs = status.get("unpooled") if isinstance(status, dict) else None
    return {ref.lower() for ref in refs or [] if isinstance(ref, str)}


def money_secrets():
    """The references whose value moves money, in lower case, as the central vault's last ok status says (vault.py
    MONEY_KEYS): empty while the hub has read no such status. The vault refuses a default_pool of each of them itself,
    so a hub that is broken into and hides this list gets no such key pooled."""
    with CENTRAL_LOCK:
        status = CENTRAL.get("status")
    refs = status.get("money") if isinstance(status, dict) else None
    return {ref.lower() for ref in refs or [] if isinstance(ref, str)}


# The product's own private source: in the default of no fleet, ever (the supervisor's decision of 26 November 2026),
# so that the read default cannot open it when the fleet's GitHub App comes to reach its account (the migration's step
# M5), by its name under any account AND by its GitHub repository id (PRODUCT_SOURCE_ID), so that a transfer or a
# rename on GitHub never leaks it into the read pool. Developer agents get it through the agents' own App. Unlike
# door_targets.VENDOR_REPOS, which every route refuses, it is kept as the owner's ("source"): their own level on its
# row, and their Give on a card, still give it.
PRODUCT_SOURCE_NAME = "founderizer-source"
PRODUCT_SOURCE_ID = 1448159325


def github_repo_id(value):
    """True when `value` is a GitHub repository id: a positive whole number, never a boolean."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 2 ** 53


def github_repo_id_of(what):
    """The GitHub repository id of `owner/name` from the newest reach or list reading in memory, or None."""
    key = str(what or "").lower()
    if not key:
        return None
    ids = (GITHUB_REACH.get("reach") or {}).get("ids")
    if isinstance(ids, dict) and github_repo_id(ids.get(key)):
        return ids[key]
    with GITHUB_REPOS_LOCK:
        found = GITHUB_REPO_IDS.get(key)
    return found if github_repo_id(found) else None


def repo_apps_record():
    """(names, ids) from the hub's own record of repositories that have a GitHub App of their own on the door
    (REPO_APPS_KV, written by POST /ui/door/repo-app and door reach reads). Accepts the legacy list of names, a list
    with {repo, repo_id} entries, or {repos, ids}. read_row only: resource_kept runs inside transactions and under
    LOCK."""
    row = read_row("SELECT v FROM kv WHERE k=?", (REPO_APPS_KV,))
    try:
        held = json.loads(row["v"]) if row and row["v"] else []
    except ValueError:
        return set(), set()
    names, ids = set(), set()
    if isinstance(held, list):
        for item in held:
            if isinstance(item, str):
                names.add(item.lower())
            elif isinstance(item, dict):
                if isinstance(item.get("repo"), str):
                    names.add(item["repo"].lower())
                if github_repo_id(item.get("repo_id")):
                    ids.add(item["repo_id"])
            elif github_repo_id(item):
                ids.add(item)
    elif isinstance(held, dict):
        for r in held.get("repos") or ():
            if isinstance(r, str):
                names.add(r.lower())
        for i in held.get("ids") or ():
            if github_repo_id(i):
                ids.add(i)
    return names, ids


def repo_apps_kept():
    """The repositories that the hub's own record names as having a GitHub App of their own on the door (REPO_APPS_KV,
    written by POST /ui/door/repo-app). read_row only: resource_kept runs inside transactions and under LOCK."""
    return repo_apps_record()[0]


def repo_apps_kept_ids():
    """The GitHub repository ids that the hub's own record names as having a GitHub App of their own on the door
    (REPO_APPS_KV), so renaming a repository on GitHub never opens it to the read pool."""
    return repo_apps_record()[1]


def repo_apps_keep(repos=(), repo_ids=()):
    """Record repositories and/or their GitHub repository ids in REPO_APPS_KV. Keeps the plain list form while no ids
    are stored and writes {repos, ids} once any repository id is known."""
    names, ids = repo_apps_record()
    new_names = names | {str(r).lower() for r in repos if isinstance(r, str) and r}
    new_ids = ids | {i for i in repo_ids if github_repo_id(i)}
    if new_names == names and new_ids == ids:
        return
    if new_ids:
        kv_set(REPO_APPS_KV, json.dumps({"repos": sorted(new_names), "ids": sorted(new_ids)}))
    else:
        kv_set(REPO_APPS_KV, json.dumps(sorted(new_names)))


def product_source(what, repo_id=None):
    """True for the product's own private source under any account, by its name (PRODUCT_SOURCE_NAME) or by its
    GitHub repository id (PRODUCT_SOURCE_ID), so renaming it on GitHub never opens it to the read pool."""
    if str(what or "").lower().rsplit("/", 1)[-1] == PRODUCT_SOURCE_NAME:
        return True
    rid = github_repo_id_of(what) if repo_id is None else repo_id
    return github_repo_id(rid) and rid == PRODUCT_SOURCE_ID


def resource_kept(rid, team=None):
    """Why this resource is the owner's alone to give, as a key of RESOURCE_KEPT: "fleet" by the list above, "owner"
    by their own entry ({"owner": true}), "money" for a key whose value moves money (money_secrets) that their own level
    has not opened, or None."""
    import door_targets
    from lifecycle import FLEET_KEYS
    team = TEAM if team is None else team
    kind, what = resource_parts(rid)
    if kind == "server":
        return "fleet"
    if kind == "secret":
        login = (team.get("logins") or {}).get(what) or {}
        door = team.get("door") if isinstance(team.get("door"), dict) else {}
        if login.get("env") in FLEET_KEYS or what.lower() in {str(ref).lower() for ref in account_secrets(team)} or \
                what.lower() in {str(ref).lower() for ref in door.get("secrets") or []} or \
                GITHUB_APP_KEY_NAME.fullmatch(str(login.get("env") or "")):
            # Fleet's own keys, an account's key, a key of the door's (its providers and production settings: no
            # agent's box gets its value, save_door_grant) and a GitHub App's key (the coordinator's validator)
            return "fleet"
    if kind == "repo" and door_targets.vendor(what):
        return "fleet"
    door = team.get("door") if isinstance(team.get("door"), dict) else {}
    if kind == "repo" and what.lower() in {str(r).lower() for r in door.get("gitops") or {}}:
        return "fleet"      # the door syncs it to a server (door_gitops): a direct token would go around its rules
    if kind == "repo" and not door_made(what) and any(
            a.get("servers") and door_commit_target(name, held, lv)
            for name, a in (team.get("agents") or {}).items() if isinstance(a, dict)
            for held, lv in (a.get("repos") or {}).items() if str(held).lower() == what.lower()):
        # a commit target of the door: a repository that an Operator (an agent that holds servers through the door)
        # holds at a level that may be one (door_commit_holds: write or deploy, or a level that the owner set) is a
        # target of kind app or devops in the door's file (DoorAccess.operatorGitHub), whose commits the door checks
        # (NEVER_PATHS: policy.hujson, .github/**, AGENTS.md); a direct write token would go around that (the Door
        # area's read of the pool default). A read that the manager gave an Operator is no target, so it keeps
        # nothing (a Mac app before the targets of UI-API 1.364 still makes it one: VAULT.md limit 32). One that the
        # door made stays as N3 gives it. Any level of the owner's own opens it at that level, as their level opens a
        # key that moves money (the Door area's ruling of 28 November 2026: operator_needs_owner asks for write or
        # deploy, and the row refused any level, so each write grant there was a card for ever). A read holds no
        # commit power; at write or deploy GitHub's branch protection or rulesets are the owner's tool for the commits
        # (VAULT.md limit 32). An Operator's own grant still needs write or deploy on the row (operator_needs_owner).
        entry = (team.get("resources") or {}).get(rid)
        if isinstance(entry, dict) and entry.get("max"):
            return None
        if isinstance(entry, dict) or not repo_account_entry(what, team):
            return "door_target"
        # the owner's level for its account (REPO_ACCOUNT) opens it as their own level does (Door, 28 Nov); the checks
        # below still keep a repository with a GitHub App of its own and the product's source
    entry = (team.get("resources") or {}).get(rid)
    if isinstance(entry, dict) and entry.get("owner") is True:
        return "owner"
    if isinstance(entry, dict) and entry.get("max"):
        # the owner's own level, which also opens a key that moves money or an OAuth server; but a key that moves money
        # that came into the value that they pooled took it out of the vault's pool (vault.py intake): kept until they set
        # its level again, which signs their pool
        if kind == "secret" and what.lower() in money_secrets() and what.lower() in vault_unpooled():
            return "money"
        return None
    # before the door's first reading (and after one that failed) only the hub's own record of the route keeps such a
    # repository; both the repo-apps list and the product's source match by GitHub repository id too, so renaming on
    # GitHub never leaks them into the read pool
    repo_id = github_repo_id_of(what) if kind == "repo" else None
    if kind == "repo" and (what.lower() in ((GITHUB_REACH.get("reach") or {}).get("own") or ()) or     # no read starts
                           what.lower() in repo_apps_kept() or
                           (repo_id is not None and (repo_id in ((GITHUB_REACH.get("reach") or {}).get("own_ids") or ())
                                                     or repo_id in repo_apps_kept_ids()))):
        # M2/M5: a repository with a GitHub App of its own on the door (the developer agents' source): only the owner's
        # own level gives it, never the default, so that no other worker reads it by the pool (the order's M5)
        return "owner"
    if kind == "repo" and product_source(what):
        return "source"
    if kind == "tool":
        why = kept_app(what, team)
        if why:
            return why          # a payment, code, cloud or DNS host's app, or an admin's (kept_app): their level opens it
    if kind == "secret" and what.lower() in money_secrets():
        return "money"
    if kind == "secret" and what.lower() in vault_unpooled():
        return "owner"      # the vault holds it out of its pool (their "Only you", a round's unpool): a give would wait
    return None


def resource_held(kind, what, team=None):
    """True when the hub's own record shows that the fleet holds this resource, so the default can cover it: a secret
    or an MCP server of the catalog, a repository that an agent holds, that the door made or that the fleet's GitHub
    App reaches (github_reaches), a Google account that is connected. An id that no record names stays the owner's to
    give, as before. A repository's default stops at read (DEFAULT_TOP) however it is held, so a hold that the manager
    gave, with no reading of the App, keeps it in the pool and lifts no level (the coordinator's validator, M2)."""
    team = TEAM if team is None else team
    if kind == "secret":
        return what in (team.get("logins") or {})
    if kind == "tool":
        servers = team.get("mcp") if isinstance(team.get("mcp"), dict) else {}
        return what in tool_catalog(team) or what in servers
    if kind == "repo":
        return any(what.lower() == str(repo).lower() for a in (team.get("agents") or {}).values()
                   if isinstance(a, dict) for repo in (a.get("repos") or {})) or door_made(what) or \
            github_reaches(what)
    if kind in ("drive", "gmail"):
        return what in google_services_now()[0]
    return False


def resource_standing(rid, team=None):
    """The standing that counts for one resource (owner feature pool_default): None where it is the owner's alone to
    give (resource_kept); the owner's own entry {"max", "to", "by": "owner"}; else, for a resource that the fleet holds
    (resource_held), the default {"max": default_top(kind), "to", "by": "default"}: a repository up to read, a Gmail
    up to write, each other kind up to its own top level."""
    team = TEAM if team is None else team
    kind, what = resource_parts(rid)
    if not kind or resource_kept(rid, team):
        return None
    entry = (team.get("resources") or {}).get(rid)
    if isinstance(entry, dict) and entry.get("max"):
        return {"max": entry["max"], "to": entry.get("to", RESOURCE_AUDIENCE), "by": "owner"}
    if not resource_held(kind, what, team):
        return None
    account = repo_account_entry(what, team) if kind == "repo" else None
    if account and door_made(what):     # N3 stays: a door-made repository takes no account level (a read of the
        account = None                  # database, only where an account row is there)
    if account:         # the owner's level for each repository of its account (REPO_ACCOUNT)
        return {"max": account["max"], "to": account["to"], "by": "owner", "account": account["account"]}
    return {"max": default_top(kind), "to": RESOURCE_AUDIENCE, "by": "default"}


def own_hold_covers(agent, kind, what, level):
    """This agent's own level of this thing when it holds it at this level or higher and can use it (card_holders, the
    record that card_access reads), else None. A hold that no grant puts right (card_dead) or a repository that no
    GitHub App reaches (team_repo_owner_step) is none: the owner's card is the route then, as card_access allows it.
    It commits nothing, as grant_check needs."""
    if level not in RESOURCE_LEVELS.get(kind, ()):
        return None
    own = next((h["level"] for h in card_holders(kind, what.lower() if kind == "repo" else what)
                if h["agent"] == agent), None)
    if not level_at_least(kind, own, level) or card_dead(kind, what) or (kind == "repo" and
                                                                       team_repo_owner_step(what)):
        return None
    return own


def nothing_to_give(agent, own, level):
    """The refusal of a grant of a level that the agent holds already (own_hold_covers): nothing to give, and no route
    (the repo-reach validator's D2)."""
    return (f"{agent} holds it at {level} already: nothing to give." if own == level else
            f"{agent} holds it at {own} already, which covers {level}: nothing to give.")


def owner_level_route(agent, rid, kind, what, level):
    """The one route of a grant that needs the owner's own level, in the words of a refusal: the agent that holds it at
    that level already does that part of the work (card_access refuses the owner's card then, the owner, 29 October
    2026: asked only for what no agent holds), else the owner's card names the agent, which their Give settles (the
    coordinator's validator of 26 November 2026: a refusal that sends the manager to a card that card_access refuses
    asks the owner nothing). The agent that asks holds it at that level itself: nothing to give, and no route (the
    repo-reach validator's D2: card_access refuses that card too)."""
    own = own_hold_covers(agent, kind, what, level)
    if own:
        return nothing_to_give(agent, own, level)
    held = [h["agent"] for h in card_holders(kind, what.lower() if kind == "repo" else what)
            if h["agent"] != agent and level_at_least(kind, h["level"], level if level in RESOURCE_LEVELS[kind]
                                                      else None)]
    if held and not card_dead(kind, what):
        return (f"{', '.join(held)} {'holds' if len(held) == 1 else 'hold'} it at that level: give that part of the "
                f"work to {held[0]} with create_task.")
    return (f'Ask the owner with raise_needs_you(needs_access="{rid}", needs_level="{level}", needs_agent="{agent}"): '
            f"their Give gives it.")


def operator_needs_owner(conf, kind, entry):
    """True when this agent's grant of this repository needs the owner's own level of write or deploy on its row: the
    door commits for an Operator (an agent that holds a server through the door) to each repository that it holds, at
    any level (DoorAccess.operatorGitHub), so a read of it is a write by the door's own token, whose push the
    repository's jobs run beside their secrets (the Door area's read of 26 November 2026, after the default's
    repository top became read). grant_check refuses such a grant, and grant_pool and need_is_yours name no such
    agent for it. A server that the agent gets after its grant is not checked here (VAULT.md limit 32)."""
    return kind == "repo" and bool((conf or {}).get("servers")) and not (
        (entry or {}).get("by") == "owner" and (entry or {}).get("max") in ("write", "deploy"))


def resource_top(rid, team=None):
    """The highest level of this resource that the manager may give now, or None (resource_standing)."""
    return (resource_standing(rid, team) or {}).get("max")


def resource_parts(rid):
    """(kind, what) of a resource id, or (None, None) when it has no known kind."""
    kind, _, what = str(rid or "").partition(":")
    return (kind, what) if kind in RESOURCE_LEVELS and what else (None, None)


# The owner's level for every repository of one GitHub account (the owner's "once and for all" of 28 November 2026, the
# supervisor's piece 1 of it): a "resources" row repo:<account>/*. A repository of that account with no row of its own
# takes that level where the fleet holds or reaches it, as the default does (resource_standing); the repository's own
# row wins, an "Only you" too, and a kept repository stays kept (resource_kept comes first). One choice for each account
# in place of one card for each repository, at the owner's own risk, as a repository's own level is. The row is no
# repository: no grant gives it (grant_check), the owner's page lists it apart (resources_view "repo_accounts"), and the
# manager's pool names it as every repository of that account (grant_pool).
# What the owner's level for an account lets the manager give, in the words of the manager's line and pool line.
ACCOUNT_LEVEL_WORDS = ("you may give each repository of it that has no row of its own up to {level}, to any worker or "
                       "lead; an Operator gets one only while the account's level is write or deploy, and then the "
                       "door commits there for it; the commit targets of the door open at that level too; one that "
                       "the door made goes at write at most and never to an Operator, and a kept one stays the owner's")
REPO_ACCOUNT = re.compile(r"([a-z0-9][a-z0-9-]{0,38})/\*")         # the account part of lifecycle.REPO_NAME


def repo_account_entry(what, team=None):
    """The owner's level for the GitHub account of repository `what` ({"max", "to", "account"}), or None: team.json
    "resources" repo:<account>/* with a max. None for the account's own row."""
    team = TEAM if team is None else team
    what = str(what or "").lower()
    if "/" not in what or REPO_ACCOUNT.fullmatch(what):
        return None
    account = what.split("/", 1)[0]
    entry = (team.get("resources") or {}).get(f"repo:{account}/*")
    if not isinstance(entry, dict) or not entry.get("max"):
        return None
    return {"max": entry["max"], "to": entry.get("to", RESOURCE_AUDIENCE), "account": account}


def resource_known(kind, what, team, carried=()):
    """True when team.json can see this resource: a secret of the catalog, a tool of the catalog, a repository name, or
    an email for a Google service. A repository and an account are not listed anywhere else, so their form is the
    check: the owner's entry is what says that the fleet holds them. carried: the owner's MCP servers that a write
    carries on as they are (validate_team's kept), which a rule that came later leaves out of the catalog."""
    if kind == "secret":
        return what in (team.get("logins") or {})
    if kind == "tool":
        return what in tool_catalog(team) or what in carried
    if kind == "repo":
        return bool(REPO_NAME.fullmatch(what))
    if kind == "server":
        return bool(SERVER_HOST.fullmatch(what))
    return bool(google_account(what))


def resource_entry(rid, entry, team, carried=()):
    """One checked entry of team.json "resources": the id and what the owner says about that resource. ValueError with
    the reason, in the owner's words. carried: as for resource_known."""
    kind, what = resource_parts(rid)
    if not kind or rid != rid.lower():
        raise ValueError(f"resource {rid!r} must be <kind>:<what> in lower case, with a kind of "
                         f"{', '.join(sorted(RESOURCE_LEVELS))}")
    account = kind == "repo" and bool(REPO_ACCOUNT.fullmatch(what))     # an owner's row only, never a card's need
    if not account and not resource_known(kind, what, team, carried):
        raise ValueError(f"For {rid!r}, enter a valid email address. Check the address you entered: {what!r}."
                         if kind in ("drive", "gmail") else
                         f"For {rid!r}, your team doesn’t have {what!r} listed as a {RESOURCE_WORDS[kind]}.")
    if kind == "server":
        raise ValueError((f"Only the owner can grant access to server {rid!r}. Founderizer assigns it exclusively to "
                          "the DevOps agent for the business identified by its private network tag. The server can’t "
                          "be shared with a group of agents."))
    if entry == {"owner": True} and kind == "repo" and REPO_ACCOUNT.fullmatch(what):
        raise ValueError((f"For {rid!r}, choose one access level for all projects in the account. To select “Only "
                          "you”, open the individual project’s settings."))
    if entry == {"owner": True}:
        return {"owner": True}      # only the owner gives it (pool_default: their narrowing of the default)
    if not isinstance(entry, dict) or not entry or set(entry) - {"max", "to"}:
        raise ValueError(f'resource {rid!r} needs max, with an optional to, or is {{"owner": true}}')
    levels = RESOURCE_LEVELS[kind]
    if entry.get("max") not in levels:
        raise ValueError(f"For {rid!r}, choose one of these maximum access levels: {', '.join(levels)}.")
    if entry.get("to", RESOURCE_AUDIENCE) != RESOURCE_AUDIENCE:
        raise ValueError(f'resource {rid!r}: to is "{RESOURCE_AUDIENCE}" (any worker or lead)')
    return {"max": entry["max"], "to": RESOURCE_AUDIENCE}


def validate_resources(team, carried=()):
    """team.json "resources": up to RESOURCE_LIMIT entries, each a resource that this team has and the owner's policy
    for it. A policy says that the manager may hand that resource out, up to a level and to an audience; there is no
    other kind of entry, and no action is held back for the owner afterwards (the comment above the constants).
    carried: the MCP servers that validate_team carries on as they are, whose entries stay."""
    pool = team.get("resources", {})
    if not isinstance(pool, dict) or len(pool) > RESOURCE_LIMIT:
        raise ValueError(f"resources must map up to {RESOURCE_LIMIT} resource IDs to their standing")
    for rid, entry in pool.items():
        if str(rid).startswith("target:"):
            continue        # Targets left the hub (24 October 2026): read as it is, and it gives nothing
        resource_entry(rid, entry, team, carried)


def resource_title(kind, what, team=None):
    """The resource in the owner's words: a secret by its name in the catalog, everything else by what it is."""
    if kind == "secret":
        got = ((team or team_read()).get("logins") or {}).get(what) or {}
        return got.get("env") or got.get("title") or what
    if kind == "tool":
        return (tool_catalog(team or team_read()).get(what) or {}).get("title") or what
    return what


def resource_phrase(kind, what, team=None):
    """One resource named in a sentence: "the GitHub repository acme/web", "Gmail of a@b.com"."""
    if kind == "repo" and REPO_ACCOUNT.fullmatch(str(what)):
        return f"every GitHub repository of the account {what[:-2]}"
    name = resource_title(kind, what, team)
    return f"{RESOURCE_WORDS[kind]} of {name}" if kind in ("drive", "gmail") else f"the {RESOURCE_WORDS[kind]} {name}"


def resource_holders(kind, what, team=None):
    """[{"agent", "level"}]: the agents that have this resource now, from team.json."""
    held = []
    for name, a in sorted(((team or TEAM).get("agents") or {}).items()):
        if kind == "secret":
            level = (a.get("secrets") or {}).get(what)
        elif kind == "repo":
            level = (a.get("repos") or {}).get(what)
        elif kind == "server":
            level = (a.get("servers") or {}).get(what)
        elif kind == "tool":
            level = "use" if what in (a.get("tools") or []) else None
        else:
            got = (a.get("google") or {}).get(kind) or {}
            level = got.get("level") if got.get("account") == what else None
        if level:
            held.append({"agent": name, "level": level})
    return held


def resource_uses(kind, what, team=None):
    """(the catalog secrets that this resource needs, how its credential is held). A secret needs itself; an MCP server
    with auth "key" needs that key, and a command server the keys of its env. For the rest the hub holds the
    credential itself, so no agent can take it out of its session."""
    if kind == "secret":
        return [what], "vault"
    if kind == "repo":
        return [], "github_app"
    if kind == "server":
        return [], "door"
    if kind in ("drive", "gmail"):
        return [], "google"
    entry = tool_catalog(team or TEAM).get(what) or {}
    if not entry.get("custom", True):
        return [], "fleet"
    catalog = (team or TEAM).get("logins") or {}
    names = {entry["bearer"]} if entry.get("auth") == "key" and entry.get("bearer") else set(
        (entry.get("env") or {}).values())
    refs = sorted(ref for ref, got in catalog.items() if got.get("kind") == "api_key" and got.get("env") in names)
    return refs, "oauth" if entry.get("auth") == "oauth" else "key" if names else "none"


def resource_record(rid, agent, level, by, revision, t0=None):
    """Inside the caller's transaction: one row of resource_grants: who gave this agent this resource at this level,
    or took it back (level None), and the commit that did it. Since the grant is the authorization, this record and the commit are what the owner reads
    afterwards, so every change of a hold writes one, the owner's own and the manager's alike."""
    in_transaction("resource_record")
    return DB.execute("INSERT INTO resource_grants(ts,resource,agent,level,by,revision) VALUES(?,?,?,?,?,?)",
                      (t0 or now(), rid, agent, level, by, revision)).lastrowid


def resource_recorded(rid, agent):
    """The level that this agent's newest record of one resource says it holds, or None when no record gave it one.

    The grant is the authorization, so the record is the control: a hold in force with no row of its own is a hold
    nobody can be asked about. A commit of team.json cannot join a database transaction, so a grant_access whose hub
    died after the commit leaves exactly that, and the manager's repeat of the same request_id reads this to find
    out that its own first attempt got the hold in force and the record no further."""
    row = q1("SELECT level FROM resource_grants WHERE resource=? AND agent=? ORDER BY id DESC LIMIT 1", (rid, agent))
    return row["level"] if row else None


def resource_history(rid, limit=RESOURCE_HISTORY):
    """The newest changes of who holds one resource, newest first: what GET /ui/resources carries for the owner."""
    return [dict(r) for r in q("SELECT id, ts, agent, level, by, revision FROM resource_grants WHERE resource=? "
                               "ORDER BY id DESC LIMIT ?", (rid, limit))]


# ---- the numbered record of each change of access (B-1543; the table hold_changes)
#
# resource_grants above says who gave what, at the routes that write it. A card that takes access back needs more: the
# number of the last change of each hold, whichever way it came (a page, a card, a plan, a hand edit, an older hub),
# so that the same level given again is another hold than the one that the owner's yes was about. So this record reads
# no route: it reads the configuration's own history, one commit after the other, and writes one row for each hold
# that a commit changed. A commit that changes no hold leaves no row, and an edit of the hub's checkout that nobody has
# committed is in no commit: it gets its row with its commit.
#
# The mark (HOLD_CHANGES_MARK) is the commit up to which that history is in the table. The rows and the mark land in
# one transaction (hold_changes_write, the one writer), so a stop of the hub, or a git that gives no answer, leaves the
# mark behind the configuration: the next look goes on from there, and a reader never takes a failed look for "nothing
# changed" (hold_changes_after). Where the history cannot be followed (the first look of these records, a restored
# copy, a mark that the history does not lead to, a version that is no team), one row of source "gap" says so: every
# hold can have changed there, so the number of the last change of a hold is that of its own newest row or of the
# newest gap, whichever is higher.
#
# A row names its agent, and a name can go to another agent. rename_rows and free_name move the rows that are in the
# table. For the changes that are not in it yet, a rename is read from the hub's own commit of it; the end of a removal
# is no commit, so the mark keeps it (hold_name_freed) until the look that writes those changes.
#
# What a hold is here: each secret, repository, server, tool, Google service and Drive folder that team.json gives an
# agent, and each login that its profile lists, which stays in force when team.json's own grant of it ends. The Tools
# boxes, the vault settings and the chat accounts are no holds of this record.
HOLD_CHANGES_MARK = "hold_changes_mark"     # kv: {"commit": id, "db": the records' db_id} and, while names were freed
#                                             since that commit, "freed": [[commit, name, its spent name], ...] in order
HOLD_CHANGES_TRIES = 3                      # looks in a row that another look's write overtook
COMMIT_TIME = re.compile(r"[0-9]{1,11}")    # seconds, as git writes a commit's time: none after the year 5138


class HoldsUnread(Exception):
    """The record of the changes of access cannot be brought up to the configuration's commit of now."""


def team_holds(a):
    """{resource id: level} of one agent's entry of team.json, by the ids of resource_grants; a read-only hold of a tool
    is tool:<name>:read, and a Drive folder is drive:<account>/<folder id>."""
    held = {f"secret:{ref.lower()}": level for ref, level in (a.get("secrets") or {}).items()}
    held.update((f"repo:{name.lower()}", level) for name, level in (a.get("repos") or {}).items())
    held.update((f"server:{host}", level) for host, level in (a.get("servers") or {}).items())
    held.update((f"tool:{name}", "use") for name in a.get("tools") or [])
    held.update((f"tool:{name}:{TOOL_READ_LEVEL}", TOOL_READ_LEVEL) for name in a.get("tool_reads") or [])
    held.update((f"{service}:{got['account']}", got["level"]) for service, got in (a.get("google") or {}).items())
    folders = a.get("drive_folders") or {}
    held.update((f"drive:{folders['account']}/{folder}", level) for folder, level in
                (folders.get("folders") or {}).items())
    if a.get(MICROSOFT):
        held[f"{MICROSOFT}:{a[MICROSOFT]['account']}"] = a[MICROSOFT]["level"]
    return held


def hold_files(commit, paths):
    """{path: its bytes at `commit`, or None for a path that the commit holds no file at}. kit_files gives None for a
    read that failed too, so git says once more which of those paths are files: HoldsUnread for one that is, and for no
    answer. Another repository's commit (a submodule) at the path is no file, for the hub's own readers too."""
    files = kit_files(commit, paths) if paths else {}
    none = [p for p in paths if files.get(p) is None]
    if none:
        code, out, _ = git_kit("ls-tree", "-z", commit, "--", *none, errors="surrogateescape", raw=True)
        there = [entry.split("\t", 1)[1] for entry in out.split("\0") if entry.split(" ", 2)[1:2] == ["blob"]]
        if code or there:       # an entry is "<mode> <kind> <id>\t<path>"
            raise HoldsUnread(f"git gives no {none[0] if code else there[0]} of commit {commit[:12]} now")
    return files


def holds_at(commit):
    """{agent: {(source, resource id): level}} of the configuration at `commit`, with each agent of its team; None when
    that version holds no team that can be read; HoldsUnread when git does not give it now."""
    data = hold_files(commit, ["team.json"])["team.json"]
    if data is None:
        return None
    try:
        held = {name: {("team", rid): level for rid, level in team_holds(a).items()}
                for name, a in json.loads(data)["agents"].items()}
        for name, holds in held.items():    # a hand edit that no row can keep is no team either: a level that is no
            "".join([*holds.values(), *(rid for _, rid in holds)]).encode()             # text, or half a character
    except (ValueError, TypeError, KeyError, AttributeError):
        return None
    if any("/" in name or not name.isprintable() for name in held):     # no name of a profile's file
        return None
    paths = {name: f"profiles/{name}.md" for name in held}
    files = hold_files(commit, list(paths.values()))
    for name, path in paths.items():
        sections = parse_profile((files[path] or b"").decode("utf-8", "replace"))
        for ref in PROFILE_LOGINS.findall(next((s["text"] for s in sections if s["key"] == "logins"), "")):
            held[name]["profile", f"secret:{ref.lower()}"] = "use"
    return held


def hold_changes_events(mark, head):
    """What the configuration's history from the commit `mark` to `head` changed, in its order, for hold_changes_write:
    ("renamed", old, new) for a rename that the hub made, which moves the holds and their rows and changes none, and
    ("row", its fields) for the rest. A rename by hand reads as a hold that ended and one that was given."""
    code, _, said = git_kit("merge-base", "--is-ancestor", mark, head)
    if code != 0:       # 1 with no word is git's no; a commit that is not here, or a git that failed, has words
        there, out, _ = git_kit("rev-list", "--no-walk", "--ignore-missing", head, mark)
        if there != 0 or ({mark, head} <= set(out.split()) and (code != 1 or said)):
            raise HoldsUnread("git could not compare the commit of the mark with the configuration's")
        return [hold_gap(head)]
    # The line of commits that the hub's checkout moved along. A merge counts as what it changed on that line. Anybody
    # who can write the configuration can write a subject, so each field ends with the one byte that no commit can hold.
    code, out, _ = git_kit("log", "--no-show-signature", "--first-parent", "--reverse", "-z",
                           "--format=%H%x00%ct%x00%s", f"{mark}..{head}", "--", "team.json", "profiles", timeout=60,
                           errors="surrogateescape", raw=True)
    if code:
        raise HoldsUnread("git could not list the versions of the configuration")
    fields = out.split("\0")
    commits = [tuple(fields[i:i + 3]) for i in range(0, len(fields) - 1, 3)]
    if fields[-1] or not all(len(c) == 3 and COMMIT_ID.fullmatch(c[0]) and COMMIT_TIME.fullmatch(c[1])
                             for c in commits):
        return [hold_gap(head)]     # git answered, and says the same at each look: a wait here would never end
    if not commits or commits[-1][0] != head:   # head itself: a merge can leave out what the side of the mark changed
        commits.append((head, now(), ""))
    events, before = [], holds_at(mark)
    if before is None:
        return [hold_gap(head)]
    for commit, at, subject in commits:
        after = holds_at(commit)
        if after is None:
            events.append(hold_gap(commit, float(at)))
            continue
        renamed = REPO_WRITERS_RENAME.fullmatch(subject)
        if renamed:
            old, new = renamed.groups()
            if old in before and new not in before and new in after and old not in after:
                before[new] = before.pop(old)
                events.append(("renamed", old, new))
        for agent in sorted(before.keys() | after.keys()):
            was, held = before.get(agent, {}), after.get(agent, {})
            events += [("row", (float(at), agent, *key, was.get(key), held.get(key), commit))
                       for key in sorted(was.keys() | held.keys()) if was.get(key) != held.get(key)]
        before = after
    return events


def hold_changes_since(mark, freed, head):
    """hold_changes_events from the commit `mark` to `head`, with the names that were `freed` on the way: at the commit
    where a name was freed, ("freed", name, its spent name) gives the changes before it to the agent that was removed.
    A later agent of the name keeps the changes after it."""
    events = []
    for commit, name, gone in freed:
        events += hold_changes_events(mark, commit) if commit != mark else []
        events.append(("freed", name, gone))
        mark = commit
    return events + (hold_changes_events(mark, head) if mark != head else [])


def hold_name_freed(name, gone):
    """Inside the transaction that gives the rows of the removed agent `name` its spent name `gone` (free_name). When
    the record is behind the configuration, a look that comes later writes that agent's last changes, its removal
    too: so the mark keeps the configuration's commit of now with both names, for hold_changes_since. With no commit
    from git now, nothing follows from the mark any more (hold_changes_mark), and the next look writes a gap."""
    in_transaction("hold_name_freed")
    held = kv_get(HOLD_CHANGES_MARK)
    mark = hold_changes_mark(held)
    head = config_head() if mark else None
    if mark and head != mark:
        kept = json.loads(held)
        kv_set_rows(HOLD_CHANGES_MARK, json.dumps(dict(kept, freed=[*kept.get("freed", []), [head, name, gone]])))


def hold_gap(commit, at=None):
    """The event of a stretch of history up to `commit` that is not known: any hold of any agent can have changed."""
    return "row", (at or now(), None, "gap", None, None, None, commit)


def hold_changes_write(held, head, events):
    """Inside a transaction, the one writer of hold_changes: the `events` of a look, in their order, and the mark at the
    commit `head`. False, with nothing written, when the mark is no longer `held`: another look wrote first, or a name
    was freed (hold_name_freed)."""
    in_transaction("hold_changes_write")
    if kv_get(HOLD_CHANGES_MARK) != held:
        return False
    # The rows of before this look: free_name and rename_rows moved them when the names changed, so under a name that
    # went to another agent since then they are that other agent's. Only an older hub's rename moved none.
    before = DB.execute("SELECT COALESCE(MAX(id),0) FROM hold_changes").fetchone()[0]
    for n, (kind, *fields) in enumerate(events):
        if kind in ("renamed", "freed"):
            name, new = fields
            moved = kind == "freed" or any(e[0] == "renamed" and e[2] == name for e in events[n + 1:])
            DB.execute("UPDATE hold_changes SET agent=? WHERE agent=? AND id>?", (new, name, before if moved else 0))
        else:
            DB.execute("INSERT INTO hold_changes(ts,agent,source,resource,was,level,revision) VALUES(?,?,?,?,?,?,?)",
                       fields[0])
    kv_set_rows(HOLD_CHANGES_MARK, json.dumps({"commit": head, "db": kv_get("db_id")}))
    return True


def hold_changes_look():
    """Bring the record up to the configuration's commit of now. git runs outside the transaction. HoldsUnread leaves
    the rows and the mark as they were. The mark is read before the commit: whatever comes between the two reads, the
    commit is then the mark's own or a later one, and a mark that another look moved meanwhile stops the write. A
    commit read first could be older than the mark, which reads as a history that does not lead there."""
    for _ in range(HOLD_CHANGES_TRIES):
        held = kv_get(HOLD_CHANGES_MARK)
        head = config_head()
        if head is None:
            raise HoldsUnread("git gave no commit of the configuration")
        mark = hold_changes_mark(held)
        if mark == head:
            return
        if holds_at(head) is None:      # the hub goes on with the team that it read before
            raise HoldsUnread(f"commit {head[:12]} of the configuration holds no team that can be read")
        events = (hold_changes_since(mark, json.loads(held).get("freed", []), head) if mark else
                  [hold_gap(head)])
        with area("quiet"), transaction():
            if hold_changes_write(held, head, events):
                return
    raise HoldsUnread("other looks at the record moved its mark each time")


def hold_changes_mark(held):
    """The commit of the mark `held`, or None for a mark from which nothing follows: none yet, a damaged one, one of
    other records than these (a restored copy), or one that kept a freed name with no commit (hold_name_freed)."""
    try:
        mark = json.loads(held or "null")
        commit, db = mark["commit"], mark["db"]
        whole = all(COMMIT_ID.fullmatch(c) for c in (commit, *(at for at, _name, _gone in mark.get("freed", []))))
    except (ValueError, TypeError, KeyError):
        return None
    return commit if whole and db == kv_get("db_id") else None


def hold_changes_keep():
    """The look after each change of access that the hub makes (apply_team, save_profile) and at its start. It raises
    nothing and stops no change: what it could not read, the next look reads. A configuration in no git repository has
    no such record."""
    try:
        if config_head() is not None:
            hold_changes_look()
    except HoldsUnread as e:
        print(f"hub: the record of the changes of access waits: {e}", flush=True)
    except Exception:
        print_fault()


def hold_changes_after(number):
    """The changes with a higher number than `number`, the oldest first, up to the configuration's commit of now: this
    looks first, so a change by hand is in it too. HoldsUnread when that cannot be known now: never an empty list."""
    hold_changes_look()
    return [dict(r) for r in db_read("SELECT id, ts, agent, source, resource, was, level, revision FROM hold_changes "
                                     "WHERE id>? ORDER BY id", (number,))]


def resource_view(rid, team, accounts):
    """One resource for GET /ui/resources: what it is, the secrets it needs, the owner's standing for it, and the
    agents that hold it now. No value and no token: a secret is its reference and its name. accounts: the services
    that each Google account allows now (google_services), so a Drive or Gmail service is connected only when its
    account allows it."""
    kind, what = resource_parts(rid)
    standing = resource_standing(rid, team)     # the owner's own, or the default (owner feature pool_default)
    uses, credential = resource_uses(kind, what, team)
    ready = True if kind not in ("drive", "gmail") else kind in accounts.get(what, ())
    view = dict({"id": rid, "kind": kind, "what": what, "title": resource_title(kind, what, team),
                 "needs": RESOURCE_NEEDS[kind], "levels": list(RESOURCE_LEVELS[kind]), "uses": uses,
                 "credential": credential, "connected": ready,
                 "grant": standing and {"max": standing["max"], "to": standing["to"], "by": standing["by"]},
                 "kept": kept_word(resource_kept(rid, team)),
                 "holders": resource_holders(kind, what, team), "history": resource_history(rid)},
                **({"folders": drive_folders_view(what, team, ready)} if kind == "drive" else {}))
    if standing and standing.get("account"):    # the owner's level for its account (REPO_ACCOUNT)
        view["grant"]["account"] = standing["account"]
    return view


def drive_folders_view(account, team, connected=True):
    """The folders of one Drive account that agents hold (drive_folders), for GET /ui/resources and the owner's page
    alone: [{"id", "link", "name", "shared", "gone", "holders", "history"}], each folder once. name and shared are
    Google's, from DRIVE_NAMES, which google_folder_found and drive_names_fill keep: None while the hub has not read
    them. gone: the account could not open the folder at the last read. They are never in resource_title or
    resource_phrase, which reach agents through the manager's pool: a folder's name is a stranger's text when a
    stranger shares the folder. history: the folder's own records, "drive:<account>/<id>"."""
    held = {}
    for name, a in sorted((team.get("agents") or {}).items()):
        df = a.get("drive_folders")
        if isinstance(df, dict) and df.get("account") == account:
            for i, level in sorted((df.get("folders") or {}).items()):
                held.setdefault(i, []).append({"agent": name, "level": level})
    with GOOGLE_LOCK:
        names = {i: dict(DRIVE_NAMES.get((account, i)) or {}) for i in held}
    old = [i for i in held if now() - names[i].get("at", 0) > DRIVE_NAME_LIFE]
    if old and connected:
        drive_names_fill(account, old)
    return [{"id": i, "link": DRIVE_FOLDER_LINK.format(i), "name": names[i].get("name"),
             "shared": names[i].get("shared"), "gone": bool(names[i].get("gone")), "holders": holders,
             "history": resource_history(f"drive:{account}/{i}")} for i, holders in held.items()]


def drive_folder_read(access, folder):
    """One folder as the account reads it: its FILE, a shared drive's root for a link to a whole shared drive, or a
    GoogleError (Google's 404 when neither is there)."""
    try:
        return google.drive_file(access, folder)
    except google.GoogleError as e:
        if e.status != 404:
            raise
        try:
            return google.shared_drive(access, folder)
        except google.GoogleError:
            raise e from None


def drive_names_fill(account, ids):
    """Read the names of these folders of one account in a thread of its own, into DRIVE_NAMES, so that the owner's
    page never waits for Google: the next reading of the page shows them. One such thread at a time."""
    if DRIVE_NAMES_BUSY.is_set():
        return
    DRIVE_NAMES_BUSY.set()

    def run():
        try:
            access = google_access(account, "drive")
            for i in ids:
                try:
                    f = drive_folder_read(access, i)
                    entry = {"name": f.get("name"), "shared": bool(f.get("shared") or f.get("drive_id")), "gone": False}
                except google.GoogleError as e:
                    if e.status not in (403, 404):
                        continue
                    entry = {"name": None, "shared": None, "gone": True}
                with GOOGLE_LOCK:
                    DRIVE_NAMES[(account, i)] = dict(entry, at=now())
        except ToolError:
            pass                # the account is not connected now: the page says so on its account
        finally:
            DRIVE_NAMES_BUSY.clear()
    threading.Thread(target=run, name="drive-names", daemon=True).start()


def resource_ids(team, accounts):
    """Every resource that the owner's page shows: each secret of the catalog, each tool of the catalog, each
    repository and each Google service that an agent already has, each service that a connected account allows, and
    each entry of team.json "resources", so one that nobody holds yet shows too. A Connect asks Google for one service
    (owner API 1.185), so an account that allows Gmail only is no Drive account: its Drive shows only while an agent
    or the owner's standing still names it, and then as not connected."""
    ids = {f"secret:{ref}" for ref in (team.get("logins") or {})}
    ids |= {f"tool:{name}" for name in tool_catalog(team)}
    ids |= {f"{service}:{email}" for email, services in accounts.items() for service in services}
    for a in (team.get("agents") or {}).values():
        ids |= {f"repo:{repo}" for repo in (a.get("repos") or {})}
        ids |= {f"{service}:{got['account']}" for service, got in (a.get("google") or {}).items()
                if isinstance(got, dict) and got.get("account")}
        if isinstance(a.get("drive_folders"), dict) and a["drive_folders"].get("account"):
            ids.add(f"drive:{a['drive_folders']['account']}")      # an account whose agents hold folders of it only
    ids |= {rid for rid in (team.get("resources") or {}) if resource_parts(rid)[0] and
            not (rid.startswith("repo:") and REPO_ACCOUNT.fullmatch(resource_parts(rid)[1]))}     # no repository
    return sorted(ids, key=lambda rid: (list(RESOURCE_LEVELS).index(resource_parts(rid)[0]), rid))


def resources_view(team, resources=None, repo_accounts=None):
    """GET /ui/resources: the kinds, the owner's marks and every resource with its standing and its holders.
    resources and repo_accounts: the lists of a page of the Release B form (resources_read) in place of every one."""
    accounts = {a["email"]: google_services(a) for a in google_view(team)["accounts"]}
    return {"kinds": [{"kind": kind, "title": RESOURCE_TITLES[kind], "word": RESOURCE_WORDS[kind],
                       "levels": list(levels), "needs": RESOURCE_NEEDS[kind]}
                      for kind, levels in RESOURCE_LEVELS.items() if kind != "server"],     # the app gives these
            "audience": RESOURCE_AUDIENCE, "limit": RESOURCE_LIMIT,
            "resources": [resource_view(rid, team, accounts) for rid in resource_ids(team, accounts)]
            if resources is None else resources,
            # the owner's level for each repository of a GitHub account (REPO_ACCOUNT): no row of the page's list
            "repo_accounts": repo_accounts_view(team) if repo_accounts is None else repo_accounts}


def repo_accounts_view(team):
    """The owner's level for each repository of a GitHub account (REPO_ACCOUNT), in the order of its row
    repo:<account>/* (so "a-b" before "a")."""
    return [{"account": resource_parts(rid)[1][:-2], "max": entry["max"], "to": entry.get("to", RESOURCE_AUDIENCE)}
            for rid, entry in sorted((team.get("resources") or {}).items())
            if rid.startswith("repo:") and REPO_ACCOUNT.fullmatch(resource_parts(rid)[1])
            and isinstance(entry, dict) and entry.get("max")]


# GET /ui/resources (SPEC-V34 B3.1): agent (the resources that this agent holds), kind (one kind, or several with
# commas), needs (the resources that use this catalog secret), query (words in a resource's id or title, or in an
# account), section (resources | repo_accounts), limit (1 to 100, 50, for each list), after_id (resources after this id
# in the page's order: by kind, then id) and after_account (accounts after this one). The filters run before any
# resource is built, so a page reads the grant history of its own resources alone. agent, kind other than repo and needs
# leave no account: an account is the owner's level for every repository of it, which no agent holds and no secret
# serves. The Release B form gives repo_accounts by account, so "a" comes before "a-b".
RESOURCES_READ = ("agent", "kind", "needs", "query", "section", "limit", "after_id", "after_account")


def resources_read_form(query):
    """The Release B form of GET /ui/resources that the call asks for (owner_b_form), checked: a Refusal 400."""
    form = owner_b_form(query, RESOURCES_READ, "a resource")
    if form is None or not form["paged"]:
        return form
    agent, section = query.get("agent"), query.get("section")
    kinds = [k.strip() for k in query["kind"].split(",")] if "kind" in query else None
    after_id, after_account = owner_b_text(query, "after_id"), owner_b_text(query, "after_account")
    if agent is not None and not AGENT_NAME.match(agent):
        raise Refusal(400, "Enter an agent’s name.")
    if kinds is not None and (not kinds or any(k not in RESOURCE_LEVELS for k in kinds)):
        raise Refusal(400, (f"Choose one or more of these types: {', '.join(RESOURCE_LEVELS)}. Separate multiple types "
                            "with commas."))
    if section not in (None, "resources", "repo_accounts"):
        raise Refusal(400, "section must be resources or repo_accounts")
    if after_id is not None and after_account is not None:
        raise Refusal(400, "after_id pages the resources and after_account the accounts: give one of them")
    if after_id is not None and section == "repo_accounts" or after_account is not None and section == "resources":
        raise Refusal(400, "after_id goes with section=resources and after_account with section=repo_accounts")
    if after_id is not None and not resource_parts(after_id)[0]:
        raise Refusal(400, "after_id must be the id of a resource, as the page gave it")
    section = section or ("resources" if after_id is not None else "repo_accounts" if after_account is not None
                          else None)
    form.update(agent=agent, kinds=kinds, needs=owner_b_text(query, "needs"), words=owner_b_text(query, "query"),
                section=section, after_id=after_id, after_account=after_account,
                limit=owner_b_limit(query, 100, OWNER_PAGE_LIMIT))
    return form


def resources_read(team, form, generation, revision, sha):
    """Read the Release B page from the caller's state_moment(). Return the rows before scrub() in the original
    order and the full count of eligible resources.
    Only the resources of the page are built (resource_view reads each one's grants). `github.unreached` is of the
    page's repositories, and always an object."""
    accounts = {a["email"]: google_services(a) for a in google_view(team)["accounts"]}
    order, words = list(RESOURCE_LEVELS), (form["words"] or "").lower()

    def key(rid):
        return order.index(resource_parts(rid)[0]), rid

    def keeps(rid):
        kind, what = resource_parts(rid)
        if form["kinds"] is not None and kind not in form["kinds"]:
            return False
        if form["agent"] is not None and form["agent"] not in {h["agent"] for h in resource_holders(kind, what, team)}:
            return False
        if form["needs"] is not None and form["needs"] not in resource_uses(kind, what, team)[0]:
            return False
        return not words or any(words in scrub(text).lower() for text in (rid, resource_title(kind, what, team)))
    eligible = [] if form["section"] == "repo_accounts" else [
        rid for rid in resource_ids(team, accounts)
        if (form["after_id"] is None or key(rid) > key(form["after_id"])) and keeps(rid)]
    held = form["agent"] is None and form["needs"] is None and (form["kinds"] is None or "repo" in form["kinds"])
    owned = [] if form["section"] == "resources" or not held else sorted(
        (a for a in repo_accounts_view(team) if (form["after_account"] is None or a["account"] > form["after_account"])
         and (not words or words in scrub(a["account"]).lower())), key=lambda a: a["account"])
    page = [resource_view(rid, team, accounts) for rid in eligible[:form["limit"]]]
    answer = dict(resources_view(team, page, owned), db=generation, revision=revision, sha256=sha)
    answer["github"] = {"unreached": github_unreached(r["what"] for r in page if r["kind"] == "repo")}
    return answer, len(eligible)


def resources_page(answer, count, form):
    """The page of resources_read after scrub(): `count` resources are eligible, of which `answer` holds the first
    ones, and every eligible account. With mcp_pack=2 the packing may leave out repositories of the page, and
    `github.unreached` keeps only those of the resources that the page gives."""
    out = owner_lists(answer, [("resources", answer["resources"], "more", "next_after_id", "id", count),
                               ("repo_accounts", answer["repo_accounts"], "repo_accounts_more", "next_after_account",
                                "account", None)], form)
    given = {r["what"] for r in out["resources"] if r.get("kind") == "repo"}
    unreached = out["github"].get("unreached") if isinstance(out["github"], dict) else None
    out["github"] = dict(out["github"] if isinstance(out["github"], dict) else {},
                         unreached={k: v for k, v in (unreached or {}).items() if k in given})
    return out


def save_resource(body):
    """One owner change of team.json "resources": the standing of one resource. None ("Only you" on the owner's page)
    keeps it for the owner as {"owner": true}, so that it stays theirs under the default (owner feature pool_default);
    "default" takes the entry out, so the default counts again. The owner's own grants do not change with it; only who
    may hand this resource out. A new standing of one of the product's own repositories is refused, as grant_check would
    refuse each grant from it; one from before can be taken out, and validate_team keeps it."""
    rid, policy = body["resource"], body["policy"]
    kind, what = resource_parts(rid)
    if policy is None and kind == "repo" and REPO_ACCOUNT.fullmatch(what):
        policy = "default"      # an account has no "Only you": the owner tools' null takes its row back

    def change(team):
        pool = dict(team.get("resources") or {})
        try:
            entry = None if policy == "default" else resource_entry(rid, {"owner": True} if policy is None else policy,
                                                                    team)
        except ValueError as e:
            raise Refusal(400, str(e)) from None
        if pool.get(rid) == entry or (entry is None and rid not in pool):
            return False
        refused = resource_level_refusal(rid, entry, team)
        if refused:
            raise refused
        if entry is None:
            pool.pop(rid, None)
        else:
            pool[rid] = entry
        if pool:
            team["resources"] = dict(sorted(pool.items()))
        else:
            team.pop("resources", None)
        return True
    result = save_integration(body["base_sha256"], change, f"Owner changed the standing of {rid}")
    entry = resource_standing(rid)
    if result["changed"]:
        said = f"you may give it to {entry['to']}, at most {entry['max']}" if (entry or {}).get("max") else \
            "only the owner gives it now"
        if kind == "repo" and REPO_ACCOUNT.fullmatch(what):
            said = ACCOUNT_LEVEL_WORDS.format(level=entry["max"]) if (entry or {}).get("max") else \
                "each repository of it goes by its own row, or by the default, again"
        emit(manager_name(), "say", f"[hub] The owner changed the standing of {resource_phrase(kind, what)}: {said}." +
             (team_no_holder_for(rid) if (entry or {}).get("max") else ""))
    return dict(result, resource=rid, policy=entry)


def resource_level_refusal(rid, entry, team):
    """None, or the Refusal of the owner's own level `entry` for one resource in `team` (POST /ui/resources): a level
    on one of the product's own repositories, or on a resource that the fleet runs on. A commit target of the door
    takes any level, which opens it at that level (the Door area's ruling of 28 November 2026). No level (None, or
    "Only you") is never refused."""
    import door_targets
    if entry is None or not entry.get("max"):
        return None
    kind, what = resource_parts(rid)
    if kind == "repo" and door_targets.vendor(what):
        return Refusal(400, code="repo_vendor", names={"repo": what})
    if resource_kept(rid, team) == "fleet":
        return Refusal(400, f"{resource_phrase(kind, what)}: {RESOURCE_KEPT['fleet']}")
    return None


def take_resource(body):
    """POST /ui/resources/take: the owner takes one agent's hold of one resource back, in one step, whoever gave it.
    It changes that one hold of the current team.json, so it needs no base, as the secrets grant route does. The same
    paths as a grant, so the commit, the record and the log read the same way."""
    rid, agent = body["resource"], body["agent"]
    kind, what = resource_parts(rid)
    if agent not in agents():
        raise Refusal(404, code="no_such_agent")
    servers = TEAM.get("mcp") if isinstance(TEAM.get("mcp"), dict) else {}
    # a take-back is always safe, also of a server that a rule which came later leaves out of the catalog
    if not resource_known(kind, what, TEAM, servers):
        raise Refusal(404, f"Your team doesn’t have access to {rid}.")
    if kind == "server":        # DevOps plan C4 and "Yes, by business": the app gives a server and takes it back
        raise Refusal(409, ("Founderizer gives server access only to the DevOps agent for the business identified by "
                            "the server’s private network tag. That agent must have its own server with the "
                            "business’s operator tag. Founderizer removes access when you remove the tag. This "
                            "requires a connection to external servers."))
    phrase = resource_phrase(kind, what)
    held = next((h["level"] for h in resource_holders(kind, what) if h["agent"] == agent), None)
    result = grant_resource("owner", rid, agent, None, phrase)
    if result["changed"] or resource_recorded(rid, agent) is not None:
        with transaction():
            resource_record(rid, agent, None, "owner", result["revision"])
    # One receipt for every kind, so the page reads a secret's hold like a repository's.
    return {"resource": rid, "agent": agent, "had": held,
            **{k: result[k] for k in ("revision", "sha256", "changed")}}


def grant_fits(agent, entry, team=None):
    """True when the owner's policy of one resource covers this agent: a worker or a lead (never the manager, which
    would be granting to itself). The level is a separate question, which grant_check answers; this rule alone says
    who could be given the resource at all, so see_capacity and grant_check never disagree about it. A reviewer (gate
    step 7) takes access only from the owner, so the manager can give it none (grant_check)."""
    a = ((team or TEAM).get("agents") or {}).get(agent) or {}
    return a.get("role") in ("worker", "lead") and a.get("reviewer") is not True


def grant_pool(names, team=None):
    """What the manager may hand out now, for see_capacity: each resource of the pool with its level, its audience, the
    agents of this view that could be given it, and who holds it today. The pool is the authority — grant_access
    refuses everything outside it — so the manager reads it here instead of waiting for a message about it."""
    import door_targets
    pool, services = [], None
    for rid, entry in sorted((((team or TEAM).get("resources")) or {}).items()):
        kind, what = resource_parts(rid)
        if not kind or not entry.get("max"):
            continue
        if kind == "repo" and door_targets.vendor(what):
            continue        # grant_check refuses it: the door refuses the product's own repositories in every fleet
        if kind in ("drive", "gmail"):
            services = google_services_now()[0] if services is None else services      # one read for the pool
            if kind not in services.get(what, ()):
                continue        # grant_check refuses it: the account does not allow that service now
        if resource_kept(rid, team):
            continue        # the fleet runs on it: its entry from before gives nothing (resource_kept)
        if kind == "repo" and REPO_ACCOUNT.fullmatch(what):     # every repository of that account (REPO_ACCOUNT)
            pool.append({"resource": rid, "kind": kind, "title": resource_phrase(kind, what, team),
                         "max": entry["max"], "to": entry.get("to", RESOURCE_AUDIENCE), "by": "owner",
                         "levels": list(RESOURCE_LEVELS[kind]), "account": what[:-2], "eligible": [], "held_by": {}})
            continue
        pool.append({"resource": rid, "kind": kind, "title": resource_title(kind, what, team),
                     "max": entry["max"], "to": entry.get("to", RESOURCE_AUDIENCE), "by": "owner",
                     "levels": list(RESOURCE_LEVELS[kind]),
                     "eligible": [n for n in names if grant_fits(n, entry, team) and
                                  not (kind == "drive" and drive_grant(n, team)[2]) and
                                  not operator_needs_owner(((TEAM if team is None else team).get("agents") or {})
                                                           .get(n), kind, dict(entry, by="owner"))],
                     "held_by": {h["agent"]: h["level"] for h in resource_holders(kind, what, team)}})
    return pool


def grant_default(team=None):
    """see_capacity's resource_default (owner feature pool_default): the default of each resource that the fleet holds
    and that has no entry of the owner's, as one rule and not one row each (a fleet holds hundreds), and each resource
    that stays the owner's alone, with why (resource_kept)."""
    team = TEAM if team is None else team
    kept = []
    for rid in resource_ids(team, google_services_now()[0]):
        why = resource_kept(rid, team)
        if why:
            kind, what = resource_parts(rid)
            kept.append({"resource": rid, "title": resource_title(kind, what, team), "kept": kept_word(why),
                         "why": RESOURCE_KEPT[why]})
    return {"to": RESOURCE_AUDIENCE, "top": {kind: default_top(kind) for kind in RESOURCE_LEVELS if kind != "server"},
            "words": "You may give each resource that the fleet holds to a worker or a lead with grant_access, up to "
                     "the default's top of its kind (top), unless resources gives the owner's own level for it or kept "
                     "names it. Write and deploy of a repository, and send of a Gmail, come only with the owner's own "
                     "level: on its row, or for a repository on its account's row (repo:<account>/*).",
            "kept": kept}


def door_none():
    """True when this fleet has no door (team.json "door" gives no address): no server outside the fleet goes to an
    agent then, because only the owner's app gives one, at its door round."""
    return not isinstance(TEAM.get("door"), dict) or not TEAM["door"].get("address")


def no_door_for(what):
    """True when nobody can give the server `what` to an agent: the fleet has no door, it is no machine of the fleet
    (by name: with no door, fleet_server is False for every one), and no agent holds it from an earlier record (that
    holder still takes the work). A report of 2 December 2026: in such a fleet the manager sent the owner to a page of
    the app that has no step for it."""
    known = {str(s).lower() for s in {*server_names(TEAM), *held_servers(TEAM)}}
    return door_none() and str(what).lower() not in known


def no_door_words(what):
    return (f"This fleet has no door, so nobody can give {what} to an agent: a server outside the fleet goes to an "
            f"agent only through the door. Tell the owner that in plain words, and name no page or setting of their "
            f"app for it.")


def grant_check(agent, rid, level, folder=False):
    """The reason the manager may not give this agent this resource at this level, or None when it may. The pool
    decides, then the audience, then the level. A refusal says what the owner would have to do, so the manager asks
    for the one thing that is missing instead of a list of grants.

    folder: the grant is of one folder of the Drive account `rid` (grant_access with a folder). The account's standing
    covers each of its folders, up to its max (design section 7 of Drive access to some folders only). The grant sets
    the agent's level of that folder, higher or lower, as every grant sets its level, and keeps its other folders and
    its whole Drive of that account; it takes the place of a whole Drive of another account, as a whole-Drive grant
    does, and never of folders."""
    kind, what = resource_parts(rid)
    if not kind:
        raise ToolError(f"resource must be <kind>:<what>, with a kind of {', '.join(sorted(RESOURCE_LEVELS))}, for "
                        f"example repo:acme/web or secret:bws://<uuid>.")
    if kind == "repo" and REPO_ACCOUNT.fullmatch(what):
        raise ToolError(f"repo:{what} is the owner's level for every repository of the account {what[:-2]}, not a "
                        f"repository: give one repository of it, as repo:{what[:-2]}/<name>.")
    a = agents().get(agent)
    if a is None:
        raise ToolError(f"There is no agent {agent}.")
    if a.get("role") not in ("worker", "lead"):
        raise ToolError(f"{agent} is the {a.get('role')}: a repository, a tool, a Google service and a secret reach "
                        f"task sessions, so only a worker or a lead gets one. You never grant to yourself." +
                        team_no_holder_for(rid))
    if a.get("reviewer") is True:
        # gate step 7, Release's addition (b): a share of a resource to a reviewer from anyone but the owner is refused,
        # with the reason (the owner's grant routes do not come here)
        return (f"{agent} reviews the work of the team, so it takes no access that an agent gives it: only the owner "
                f'grants it one. Ask the owner with raise_needs_you(reason="access", needs_access="{rid}", '
                f'needs_agent="{agent}"), and say what the work needs it for.')
    if kind == "repo":
        import door_targets
        if door_targets.vendor(what):
            # the door refuses the product's own repositories in every fleet, so a grant of one would be taken and
            # never work, also from the pool: the words of the owner's grant routes (vendor_repo_check)
            return refusal_words.words("repo_vendor", {"repo": what})
    if kind == "server" and fleet_server(what):
        # the owner, 17 November 2026: a problem on one of the fleet's own servers is an agent's work, never his
        return FLEET_SERVER_NOTE.format(server=what) + door_fleet_change_words()
    if kind == "server" and no_door_for(what):
        return no_door_words(what)
    if kind == "server":        # DevOps plan C4 and "Yes, by business": the owner's app gives it, by its tag
        return (f"A server is the owner's alone to give: their app gives each server that carries a business's Tailscale "
                f"tag to that business's DevOps agent, by itself (the agent that runs alone on a server of its own with "
                f"that business's operator tag), and to no other agent, the manager neither. Give the work on {what} "
                f"to the agent that holds it, which does it through the door, and raise no Needs-you item that asks the "
                f"owner to do the step by hand.")
    entry = resource_standing(rid) or {}
    if (entry.get("by") != "owner" or entry.get("account")) and not resource_kept(rid) and kind == "repo" and \
            door_made(what):    # N3 holds under an account's level too: only the repository's own row lifts it
        # new-projects plan N3: a repository that the door made is the manager's to give, up to write, to an agent that
        # holds no server through the door; its workflow files go through the door, and nobody gets deploy there
        if a.get("servers"):
            return (f"{agent} holds a server through the door, and a repository that the door made goes to the "
                    f"developer of the project: its Operator commits there through the door.")
        levels = RESOURCE_LEVELS[kind]
        if level not in levels:
            raise ToolError(f"level must be one of {', '.join(levels)} for a {RESOURCE_WORDS[kind]}.")
        if levels.index(level) > levels.index("write"):
            return f"The door made {what}: give it at write at most, because nobody gets deploy there."
        return None
    if entry.get("max") and operator_needs_owner(a, kind, entry):
        return (f"{agent} holds a server through the door, and the door may commit for it to each repository that "
                f"it holds, at any level (a Mac app from before the door's commit targets does): that is a write, so "
                f"only the owner's own level of write or deploy on the row of {what}, or of its account, lets you "
                f"give it. " +
                owner_level_route(agent, rid, kind, what, level))
    if not entry.get("max"):
        own = own_hold_covers(agent, kind, what, level)
        if own:     # the agent's own hold settles it: no card, which card_access refuses (D2)
            return nothing_to_give(agent, own, level)
        phrase = resource_phrase(kind, what)        # only its first letter: capitalize() would unmake MCP and a name
        # the owner is asked only for what no agent holds (the owner, 29 October 2026), so an agent that holds it and
        # can use it does that part, as raise_needs_you also says (card_access)
        held = [h["agent"] for h in card_holders(kind, what.lower() if kind == "repo" else what)
                if h["agent"] != agent and level_at_least(kind, h["level"], level if level in RESOURCE_LEVELS[kind]
                                                          else None)]
        if held and not card_dead(kind, what):
            return (f"{phrase[0].upper() + phrase[1:]} is not in the grantable pool, so you cannot give it, and "
                    f"{', '.join(held)} {'holds' if len(held) == 1 else 'hold'} it: give that part of the work to "
                    f"{held[0]} with create_task. The owner is asked only for what no agent holds.")
        kept = resource_kept(rid)
        if kept:
            return (f"You cannot give {phrase}: {RESOURCE_KEPT[kept]}. Ask the owner with raise_needs_you to grant it "
                    f"once, and say what the work needs it for.")
        return (f"{phrase[0].upper() + phrase[1:]} is not in the grantable pool, so you cannot give it. Ask "
                f"the owner with raise_needs_you to make it grantable, or to grant it once.")
    if not resource_known(kind, what, TEAM):
        return f"The fleet does not hold {resource_phrase(kind, what)} any more. Tell the owner."
    if kind == "drive" and level and drive_grant(agent)[2] and not (folder and drive_grant(agent)[0] == what):
        # Drive access to some folders only: this agent was narrowed to some folders, so a grant of a whole Drive,
        # which would widen them, is the owner's to give, and so is a folder of another account, which would take
        # their place (one account for each agent). A folder of the same account adds one.
        return (f"{shown_role(agent)} uses only some folders of the Drive of {drive_grant(agent)[0]}. A whole Drive, "
                f"which would widen them, or a folder of another account, which would take their place, is the "
                f"owner's to give: ask with raise_needs_you, and say what the work needs.")
    why = google_refusal(what, kind) if kind in ("drive", "gmail") else None
    if why:
        # A Connect asks Google for one service (owner API 1.185): an account connected for Gmail is no Drive account.
        return (f"You cannot give {resource_phrase(kind, what)}. {why} Ask the owner with raise_needs_you, and say what "
                f"the work needs it for.")
    levels = RESOURCE_LEVELS[kind]
    if level not in levels:
        raise ToolError(f"level must be one of {', '.join(levels)} for a {RESOURCE_WORDS[kind]}.")
    if levels.index(level) > levels.index(entry["max"]):
        if entry.get("by") != "owner":
            # a level above the default is the owner's own (a repository's write and deploy, a Gmail's send): the card
            # comes first, because a lower give does not do the work that the task named (the Door area's read)
            return (f"The default gives at most {entry['max']} of {resource_phrase(kind, what)}, and you asked for "
                    f"{level}, which is the owner's own level. " + owner_level_route(agent, rid, kind, what, level) +
                    ("" if own_hold_covers(agent, kind, what, level) else
                     f" Give {entry['max']} only if the work needs no more."))
        return (f"The owner allows at most {entry['max']} of {resource_phrase(kind, what)}, and you asked for {level}. "
                f"Give {entry['max']}, or ask the owner for {level}.")
    account, whole, _ = drive_grant(agent) if folder else (None, -1, {})
    if folder and account == what and whole >= levels.index(level):
        # drive_folders_fit drops a folder whose level the whole Drive reaches: it would add nothing
        return (f"{shown_role(agent)} has the whole Drive of {what} at {levels[whole]}, which holds each of its "
                f"folders: a folder adds something only at a higher level.")
    return None


def door_made(repo):
    """True when the hub's copy of the door's record shows that the door made this repository (new-projects plan N3)."""
    return bool(read_rows("SELECT 1 FROM door_record WHERE made IS NOT NULL AND lower(made)=lower(?) AND "
                          "outcome='done' LIMIT 1", (repo,)))


def resource_hold_set(a, kind, what, level):
    """One agent's hold of one repository, server, MCP server or Google service in its team.json entry `a`, or none at
    all (level None): True when it changed. The one mutation of every grant of these kinds: the owner's and the
    manager's (grant_resource) and the access of a team plan's new agent (team_add_access). team.json stores no empty
    repos, servers, tools or google, and one account for each Google service, whose new one takes the old one's place."""
    def put(field, value):
        if value:
            a[field] = value
        else:
            a.pop(field, None)
    if kind in ("repo", "server"):
        field = "repos" if kind == "repo" else "servers"
        held = dict(a.get(field) or {})
        if held.get(what) == level:
            return False
        held.pop(what, None)
        if level:
            held[what] = level
        put(field, dict(sorted(held.items())))
        return True
    if kind == "tool":
        # "use" or none: any other level is refused, so that no level that a later piece names (TOOL_READ_LEVEL) is
        # ever taken for a use here; a read hold is the agent's "tool_reads", which its own piece writes
        if level not in (None, "use"):
            raise ValueError(f"Connected tools don’t support the {level!r} access level. Allow use or remove access.")
        tools = set(a.get("tools") or [])
        if (what in tools) == bool(level):
            return False
        put("tools", sorted((tools | {what}) if level else (tools - {what})))
        return True
    if kind not in ("drive", "gmail"):      # microsoft:<account> and every kind to come: never into "google"
        raise ValueError(f"No access of type {kind!r} is available here.")
    levels = dict(a.get("google") or {})
    want = {"account": what, "level": level} if level else None
    if levels.get(kind) == want or (want is None and (levels.get(kind) or {}).get("account") != what):
        return False
    if want:
        levels[kind] = want
    else:
        del levels[kind]
    put("google", dict(sorted(levels.items())))
    if kind == "drive":
        drive_folders_fit(a)
    return True


def grant_resource(by, rid, agent, level, phrase, folder=None):
    """Give or take back one agent's hold of one resource, through the path that the owner's own grant routes use: one
    commit of the hub's checkout, checked by validate_team and applied at once. level None takes the hold back. So
    every change is a commit in git, a record the owner reads and a line of the log, and the owner takes any of it
    back in one step. Nothing about a value changes: the vault stays as it is.

    folder: the ID of one folder of the Drive account `rid`, as Google gives it: the agent's level of that folder alone
    (drive_folder_put), and no other agent's. The result's took_place_of names the account whose Drive the agent had
    before, when the folder took its place.

    The caller writes the resource_grants row, in the transaction that keeps its own receipt: a commit of team.json
    cannot join a database transaction, so the record, the receipt and the owner's line are at least one write among
    themselves, and resource_recorded is how a repeat finds a record that its first attempt did not reach."""
    kind, what = resource_parts(rid)
    if kind == "secret":
        result = save_grant({"login": what, "agent": agent, "grant": level}, by=by)
    else:
        def change(team):
            known_agents(team, [agent])
            a = team["agents"][agent]
            if kind == "drive" and folder:
                before = json.dumps([a.get("google"), a.get("drive_folders")], sort_keys=True)
                drive_folder_put(a, agent, what, folder, level, replaced)
                return json.dumps([a.get("google"), a.get("drive_folders")], sort_keys=True) != before
            return resource_hold_set(a, kind, what, level)
        replaced = {}
        done = f"gave {agent} {phrase} ({level})" if level else f"took {phrase} back from {agent}"
        result = save_integration(None, change, f"{by.capitalize()} {done}", by=by)
        if folder:
            result = dict(result, took_place_of=replaced.get(agent))
    return result


def need_names_server(row, server):
    """True when the owner pressed or ticked an option of this Needs-you item that names `server` as a whole name
    (box-1 is not box-10). A typed answer names nothing here: the manager's options carry the names. On a card with
    steps (owner API 1.404) each step's pressed option is read in that step's own options: step 1's by chosen, each
    later one's from step_chose."""
    options = need_options(row)
    keys = row.keys() if hasattr(row, "keys") else ()
    picked = [(options, row["chosen"])] if row["chosen"] is not None else []
    try:
        picked += [(options, i) for i in (json.loads(row["chose"]) if "chose" in keys and row["chose"] else [])]
    except (ValueError, TypeError):
        pass
    steps = need_steps(row)
    if steps is not None:
        picked += [(steps[k]["options"], i) for k, i in enumerate(need_steps_chosen(row) or []) if 0 < k < len(steps)]
    pattern = re.compile(rf"(?<![A-Za-z0-9._-]){re.escape(server)}(?![A-Za-z0-9._-])")
    return any(isinstance(i, int) and not isinstance(i, bool) and 0 <= i < len(listed) and pattern.search(listed[i])
               for listed, i in picked)


def t_move_agent(agent, a):
    """The manager moves an agent that shares its OS user with another (os_user_held), or itself while it runs as the
    hub's own user (manager_hub_user), to a server that the owner picked in the manager's own Needs-you item, raised
    after the hold began. Its rule is inside it: a move restarts the agent and needs the owner's sign-in there, and
    the server is the owner's choice (the owner's answers of 10 November 2026). Any other move stays the owner's."""
    target, server = str(a.get("agent") or "").strip(), str(a.get("server") or "").strip()
    m = re.fullmatch(r"N-?(\d{1,12})", str(a.get("need") or "").strip())
    if target not in agents():
        raise ToolError(f"There is no agent {target or '(none given)'}.")
    if server not in server_names():
        raise ToolError(f"There is no server {server or '(none given)'}.")
    if not m:
        raise ToolError("need is the Needs-you item in which the owner picked the server, for example N-12.")
    row = q1("SELECT * FROM needs WHERE id=?", (int(m.group(1)),))
    if not row or row["by"] != agent or row["answer"] is None or row["answered_by"] is not None:
        raise ToolError(f"N-{m.group(1)} is not your own Needs-you item that the owner answered.")
    if not need_names_server(row, server):
        raise ToolError(f"The owner's answer to N-{m.group(1)} names no server {server}: move it only to a server that "
                        f"the owner picked, by the exact name that its option gave.")
    command, stored = agent_write(agent, "move_agent", a, {"agent": target, "server": server, "need": int(m.group(1))})
    if stored:
        return stored["text"]
    done = f"{shown_role(target)} moves to {server}: the install job there runs now, and the hub tells you when it ends."
    if target == agent:
        done = f"You move to {server}: this session ends now, and your new one starts there after the owner signs you in."
    job = q1("SELECT state, created FROM server_jobs WHERE agent=? AND server=? AND kind='install' ORDER BY id DESC "
             "LIMIT 1", (target, server))
    # This item's move of it to this server is done already: its install job came after the owner's answer. Before the
    # checks of the hold, which the move itself ended.
    moved = agents()[target].get("machine") == server and kv_get(MOVED + target) and job and \
        job["created"] >= (row["answered"] or 0)
    if moved and job["state"] in JOB_OPEN:
        # a repeat whose first call reached the commit and not its receipt: what the first call would have answered,
        # while the install of that move runs
        with transaction():
            keep_command(command, {"text": done}, now())
        return done
    if moved and job["state"] == "failed":
        # the install of that move failed, and the hub told the manager to try again: the same item gives it again
        done = f"The install of {shown_role(target)} on {server} goes again, and the hub tells you when it ends."
    else:
        if target == agent:
            if not manager_hub_user():
                raise ToolError("You move yourself only while you run as the hub's own user account. Any other move "
                                "of yours is the owner's.")
        elif not os_user_held(target):
            raise ToolError(f"{shown_role(target)} has a user account of its own, so you do not move it: a move "
                            f"restarts it and needs the owner's sign-in there, which stays the owner's to ask for.")
        since = os_user_since(target)
        if since is None or (row["raised"] or 0) < since:
            held = "you" if target == agent else shown_role(target)
            raise ToolError(f"N-{m.group(1)} was raised before the hub held {held}: ask the owner again in a new "
                            f"Needs-you item.")
    rev = kit_revision(fresh=True)
    try:
        result = move_agent(target, {"server": server, "base_sha256": team_view(rev)[1]}, by=agent)
    except Refusal as e:
        raise ToolError(f"The hub refused the move: {e}") from None
    text = done + f" Revision {result['revision'][:12]}, job {result['job']}." if result.get("job") else done
    with transaction():
        keep_command(command, {"text": text}, now())
    return text


# ---------------------------------------------------------------- the manager's team changes (owner API 1.214)
#
# The owner, 17 November 2026, on what the manager should do with its team: "MANAGE the team: create more agents,
# remove others, update their prompts and responsabilities. Of course this will need my approval but I think it is the
# right shape!", and then "Yes, as written" to version 2 of the design of it
# (~/dev/founderizer-plans/manager-team-changes-design.md). Until then a yes in words let the manager do none of it:
# each add, removal, reporting line, profile and owner file was the owner's own hand in the app.
#
# The manager writes a plan with change_team. The hub checks it with the owner routes' own checks, keeps it in
# needs.team_plan, and raises the card itself: its options and its Details are the hub's words from the kept plan, and
# the manager writes only the title, the why and its own words under the Details. Only the owner's press of a yes
# option, from a client that shows the Details (the Mac, or a PC), makes the change. The hub checks the plan again at
# the press, before the answer is written: a refusal that can pass by itself (TeamPassing) leaves the card for a later
# press, and any other one, or a fact of the card that changed, closes it. Then the hub writes one commit for the whole
# plan, and the steps after it, each with a mark in kv; a pass that fails tries again once a minute (team_plans_retry)
# and at the hub's start, and the manager hears it at once. A card that cannot be made any more closes by itself
# (team_plan_sweep). No phone rings for a team card: the phone shows no Details, so it cannot press one.
TEAM_PLAN_KINDS = ("add", "remove", "profile", "settings", "lines", "owner_file")
TEAM_PLAN_FIELDS = {"add": {"server", "names", "title", "runtime", "role", "reports_to", "expertise", "profile",
                            "access"},
                    "remove": {"agent"}, "profile": {"agent", "base_sha256", "sections"},
                    "settings": {"agent", "title", "expertise", "browser"}, "lines": {"lines"},
                    "owner_file": {"path", "base_sha256", "text"}}
TEAM_PLAN_CHANGES = 12          # changes in one plan: one card is one decision of the owner's
# The most characters of a plan's changes as JSON with no ASCII escapes (ensure_ascii=False), the same text that
# t_change_team's guard searches for registered logins under LOCK, about 0.3 s for each million characters and each
# login: nothing bounded it before the owner file's own size check, and 16 MiB held LOCK for about 50 s with 10 logins
# (the security reader of the knowledge key fix, S1 of 28 November 2026). One owner file at its limit (KNOWLEDGE_LIMITS,
# 1 MiB) is at most 1,048,576 characters, twice that as JSON when every one of them is escaped (a quote, a backslash,
# a line end), and the rest of a plan is small. Counted in characters, a file of letters outside ASCII is no longer
# than a file of ASCII (its readers' round 2: the escaped form was three times as long for the search).
TEAM_PLAN_CHARS = 2 * 1024 * 1024 + 64 * 1024
TEAM_PLAN_NAMES = 3             # names that the card of a new agent offers, one yes option each
TEAM_PLAN_DETAILS_CHARS = 12000     # the hub's Details of a team card: one whole profile is about 5,000 characters
TEAM_PLAN_WORDS_CHARS = 1500    # the manager's own words, under the hub's Details
# the runtimes that the owner signs in to (lifecycle.RUNTIMES, sign_in): an agent on a key account needs the owner's
# Mac to sign its key's grant, so a plan adds none
TEAM_ADD_RUNTIMES = tuple(sorted(name for name in runtimes_with("sign_in") if not runtime_fact(name, "key_env")))
TEAM_ADD_FREE = 1536 * 1024 * 1024      # bytes of memory that a server's last reading shows free, for one more agent
# bytes that the system and the agents of a server use at the least beside a new one (its service, the helpers, a
# manager's standing session): a server that runs an agent, shows less than TEAM_ADD_FREE free, and has less than
# TEAM_ADD_FREE and these in all can never take one more agent, so a plan for it is refused at once and not kept
# waiting (a customer of 21 November 2026, whose one team server of 2 GB ran the manager). One floor, not one for each
# agent: idle agents can leave the room on a larger server, and its free memory decides there, as before.
TEAM_ADD_BESIDE = 512 * 1024 * 1024
# The access that a team plan's new agent gets with the owner's press, beside its Tools (the owner, 21 November 2026:
# "Customers should be able to use gmail and any other app!", with only the manager in the fleet): what the fleet holds
# now and the hub grants by itself. An MCP server that needs a key (team_tool_keyed) is the owner's to give in
# Founderizer, whose Mac signs the key's vault grant (GrantSigning, MCPKeyGrants); a login goes with grant_access once
# the agent is there, from the pool, or from the owner; a server is the owner's app's (grant_server).
TEAM_ADD_ACCESS_KINDS = ("gmail", "drive", "tool", "repo")
TEAM_ADD_ACCESS_MOST = 10       # resources of one new agent's access
PROFILE_MAX = 32768             # bytes of one profile, as the owner's own profile save takes it (ui_profile_save)
TEAM_PLAN_MARK = "team_plan:"   # kv, with the card's id after it: a pressed plan whose steps are not all done
TEAM_PLAN_JOB = "team_plan_job:"    # kv, with a job's id after it: the card of the plan that made that job
TEAM_PLAN_TRIES = 30            # failed passes before the hub drops a plan that it has not committed, or says it again
TEAM_PLAN_SWEEP = "team_plan_sweep_at"      # kv: the last check of the open team card (team_plan_sweep)
TEAM_PLAN_RETRY = "team_plan_retry_sweep_at"    # kv: the last pass over the pressed plans (team_plans_retry)
TEAM_PLAN_EVERY = 60            # seconds between two checks of the open team card, and between two retries
TEAM_PRESS_CLIENTS = (None, "Windows")      # owner_device_class of a press that counts: the Mac (no device), a PC
TEAM_PRESS_WHERE = ("Open this card in Founderizer on your Mac or PC, where it shows the whole change. A press here "
                    "changes nothing.")
TEAM_PRESS_WORDS = "Press the option to make this change: words change nothing on this card."
TEAM_PRESS_LATER = "The hub cannot make this change now: {why}. Press it again later; the card stays."
TEAM_PRESS_CHANGED = ("The hub did not make this change: the fleet changed after the card was made. The card is "
                      "closed, and {by} knows.")
TEAM_CLOSED_WORDS = "Closed by the hub: the fleet changed after this card was made, so nothing changed."
TEAM_PLAN_CHANGED = ("Something that it touches changed after the card was made: its people, its chat accounts, its "
                     "access, a line, a title or a file.")
# Owner API 1.280 (the owner, 21 November 2026, "Yes, as drawn" to the marks on an answered card): where the plan of
# a pressed team card stands, on the card's own row (needs.team_state). It is making exactly while the plan's mark is
# in kv (TEAM_PLAN_MARK), the record that the hub still works on it: team_plan_pressed_rows writes both in the
# owner's answer, and team_plan_end takes the mark away and writes the end in one transaction. An item with no
# pressed plan has none.
TEAM_MAKING, TEAM_MADE, TEAM_NOT_MADE = "making", "made", "not_made"
# needs.team_reason of a plan that was not made: what the owner reads at the card's mark. No code, no words of the
# manager's tools, and an agent by its name ({by}: the manager, which raised the card and hears each of these ends)
TEAM_NOT_MADE_CHANGED = ("The hub did not make this change: the fleet changed after your yes. Nothing changed, and "
                         "{by} knows.")
TEAM_NOT_MADE_TRIES = ("The hub did not make this change: it stopped after {tries} tries{why}. Nothing changed, and "
                       "{by} knows.")
TEAM_NOT_MADE_UNDONE = ("The hub did not finish this change: it was undone in the fleet's configuration, and {by} "
                        "knows.")


# A team plan while the knowledge catalog cannot be read: the press and the sweep keep its card (TeamPassing).
KNOWLEDGE_PASSING = "The hub cannot read its knowledge files now. Try again in a minute."
KNOWLEDGE_PASSING_OWNER = "the hub cannot read its knowledge files now"


class TeamPassing(ToolError):
    """A refusal of a plan that can pass by itself: a server that is busy or silent, too little memory now, an agent
    with an open task or an open case, a runtime that no agent is signed in to now, the configuration unreadable. The
    press refuses it and the card stays, the sweep leaves the card, and a pressed plan tries again. owner: the plain
    words that the owner reads."""

    def __init__(self, text, owner):
        super().__init__(text)
        self.owner = owner


def team_unread():
    """The TeamPassing of a plan while git gives no answer now for what it reads of the configuration: the revision,
    team.json, a profile (KitUnread). A plain ToolError there would close the owner's card at the sweep, and drop a
    pressed plan, with a reason that is not true (the area Setup, servers and owner tools, 20 November 2026)."""
    return TeamPassing("The hub cannot read its configuration now. Try again in a minute.",
                       "the hub cannot read its configuration now")


def team_card(need):
    """The kept plan of a team card ({changes, digest, names}), or None for every other item."""
    raw = need["team_plan"] if need is not None and "team_plan" in need.keys() else None
    return json.loads(raw) if raw else None


def team_plan_parse(given):
    """The changes of a plan as the hub keeps them, or a ToolError: their shape, the agents that they name resolved
    as call_tool resolves a tool's own fields ("Customer Support", "Nova" and "nova" are one agent), and one change of
    each thing. team_plan_effect checks the rest against the fleet."""
    if not isinstance(given, list) or not 1 <= len(given) <= TEAM_PLAN_CHANGES:
        raise ToolError(f"changes is a list of 1 to {TEAM_PLAN_CHANGES} changes, each with its kind: "
                        f"{', '.join(TEAM_PLAN_KINDS)}.")
    # the size first, before any check reads the plan: the search for logins reads it whole under LOCK
    if len(json.dumps(given, ensure_ascii=False)) > TEAM_PLAN_CHARS:
        raise ToolError(f"The changes of one plan are at most {TEAM_PLAN_CHARS:,} characters as JSON: one owner file "
                        f"at its largest, and the rest of the plan. Make a larger change in more than one plan.")
    out = []
    for c in given:
        kind = c.get("kind") if isinstance(c, dict) else None
        if kind not in TEAM_PLAN_KINDS:
            raise ToolError(f"Each change has its kind: {', '.join(TEAM_PLAN_KINDS)}.")
        extra = sorted(set(c) - TEAM_PLAN_FIELDS[kind] - {"kind"})
        if extra:
            raise ToolError(f"A change of the kind {kind} takes {', '.join(sorted(TEAM_PLAN_FIELDS[kind]))}, and not "
                            f"{', '.join(extra)}.")
        c = json.loads(json.dumps(c, sort_keys=True))
        listed = c.get("lines") if kind == "lines" and isinstance(c.get("lines"), list) else []
        for holder in [c] + [x for x in listed if isinstance(x, dict)]:
            for field in ("agent", "reports_to"):
                if isinstance(holder.get(field), str):
                    holder[field] = agent_called(holder[field]) or holder[field]
        out.append(c)
    if sum(c["kind"] in ("add", "remove") for c in out) > 1:
        raise ToolError("A plan holds at most one add or one removal, because each starts a job on a server. Write "
                        "another plan for the next one, after the owner pressed this one.")
    gone = {c["agent"] for c in out if c["kind"] == "remove" and isinstance(c.get("agent"), str)} | \
        {n for c in out if c["kind"] == "add" and isinstance(c.get("names"), list) for n in c["names"]
         if isinstance(n, str)}
    seen = set()
    for c in out:
        if c["kind"] == "lines":
            keys = [("a line of", x.get("agent")) for x in c["lines"] if isinstance(x, dict)] \
                if isinstance(c.get("lines"), list) else []
        elif c["kind"] == "owner_file":
            keys = [("the owner file", c.get("path"))]
        elif c["kind"] in ("profile", "settings"):
            keys = [(f"the {c['kind']} of", c.get("agent"))]
        else:
            keys = []
        for key in keys:
            if not isinstance(key[1], str) or not key[1]:
                continue    # no agent or no path, or not words: the step's own check refuses it with its words
            if key in seen:
                raise ToolError(f"The plan changes {key[0]} {key[1]} twice: one change of each thing in one plan.")
            seen.add(key)
            if key[0] != "the owner file" and key[1] in gone:
                raise ToolError(f"The plan adds or removes {key[1]}, so it changes nothing else of it: a new agent's "
                                f"add holds its profile, its title and its line.")
    return out


def team_quote(text):
    """Text as a quote in the Details, line by line, so that what the owner reads is the text itself. An empty line
    is "> " too, which the apps take as a line of the quote (MessageBlocks)."""
    return "\n".join("> " + line if line.strip() else "> " for line in str(text).strip().split("\n")) or "> (none)"


def team_section_change(was, now_):
    """A profile section's change on a team card: each block of its lines that changed, as the owner file's part
    shows a change (team_owner_file), and one line for the lines that stay. A whole section before and after, as
    before, made a card twice as long as the section, so the hub refused the plan that a long profile needs most:
    one that makes its section shorter (TEAM_PLAN_DETAILS_CHARS; the design "An agent keeps its own rules", slice 1).
    A section that is new or removed, or that changed only in its empty lines, reads whole, and so does a section of
    one line, as before."""
    whole = f"Before:\n\n{team_quote(was) if was else '> (none)'}\n\nAfter:\n\n{team_quote(now_) if now_ else '> (removed)'}"
    if not was or not now_:
        return whole
    old, new = ([line for line in text.split("\n") if line.strip()] for text in (was, now_))
    blocks, kept = [], 0
    # at a bounded cost (team_diff_ops): the card's sweep runs this under LOCK each minute, and a section of 8,000
    # characters can hold 4,000 lines of two words that alternate
    for op, i1, i2, j1, j2 in team_diff_ops(old, new):
        if op == "equal":
            kept += i2 - i1
        else:
            blocks.append("Before:\n\n" + (team_quote("\n".join(old[i1:i2])) if i2 > i1 else "> (none)") +
                          "\n\nAfter:\n\n" + (team_quote("\n".join(new[j1:j2])) if j2 > j1 else "> (removed)"))
    if not blocks:
        return whole
    stay = ("" if not kept else "\n\n1 line of this section stays as it is." if kept == 1 else
            f"\n\n{kept} lines of this section stay as they are.")
    return "\n\n".join(blocks) + stay


def team_said_role(team, name):
    """An agent as the owner's apps name it, from this team: shown_role's label, with the spelling and the role that
    the plan gives it (agent_spelling, agent_label). An agent that the plan adds has no name yet, since the owner
    presses one of the plan's names: its role, as "Add <role> on <server>" says it."""
    a = (team.get("agents") or {}).get(name) or {}
    if name not in agents() and a.get("title"):
        return a["title"]
    role = a.get("title") or (agents().get(name) or {}).get("title")
    return agent_label(name, role, agent_spelling(name, team.get("agents") or {}))


def server_free_memory(server):
    """Bytes of memory that the newest reading of this server shows free, or None when it shows none."""
    load = (server_reading(server, []) or {}).get("load") or {}
    total, used = load.get("memory_total"), load.get("memory_used")
    ok = all(isinstance(x, int) and not isinstance(x, bool) for x in (total, used))
    return total - used if ok else None


def server_memory_total(server):
    """Bytes of memory that the newest reading of this server shows in all, or None when it shows none."""
    total = ((server_reading(server, []) or {}).get("load") or {}).get("memory_total")
    return total if isinstance(total, int) and not isinstance(total, bool) else None


def team_add_access(team, c):
    """The access of a plan's new agent, checked against the fleet as it stands: [(rid, kind, what, level)], or a
    ToolError for what the press could never give, and a TeamPassing for what the hub cannot read now. Each resource
    passes team_access_refusal, at one of its kind's levels, once, with one account for each Google service; the pool's
    standing does not bound it, because the owner's press is the owner's own grant, as Give is."""
    given = c.get("access")
    if given is None:
        return []
    if not isinstance(given, list) or len(given) > TEAM_ADD_ACCESS_MOST or \
            not all(isinstance(x, dict) and set(x) == {"resource", "level"} for x in given):
        raise ToolError(f"access lists up to {TEAM_ADD_ACCESS_MOST} things that the fleet holds now, each "
                        f"{{resource, level}}, for example {{\"resource\": \"gmail:a@example.com\", \"level\": "
                        f"\"send\"}}.")
    out, seen = [], set()
    for x in given:
        rid, level = str(x["resource"] or "").strip().lower(), str(x["level"] or "").strip().lower()
        kind, what = resource_parts(rid)
        if kind not in TEAM_ADD_ACCESS_KINDS:
            raise ToolError("access gives a gmail:, drive:, tool: or repo: that the fleet holds now. Give a login with "
                            "grant_access once the agent is there; a server is the owner's to give in Founderizer.")
        if rid in seen:
            raise ToolError(f"access names {rid} twice.")
        if kind in ("gmail", "drive") and any(k == kind for _, k, _, _ in out):
            raise ToolError(f"access names two accounts for {GOOGLE_NAMES[kind]}: an agent has one account for each "
                            f"Google service.")
        seen.add(rid)
        levels = RESOURCE_LEVELS[kind]
        if level not in levels:
            raise ToolError(f"The level of {resource_phrase(kind, what, team)} is one of {', '.join(levels)}.")
        refused = team_access_refusal(team, kind, what)
        if refused:
            raise ToolError(refused)
        out.append((rid, kind, what, level))
    return out


def team_access_refusal(team, kind, what):
    """Why a plan's access cannot give this gmail:, drive:, tool: or repo: now, or None: the one check of a plan's
    access (team_add_access) and of the resource that the manager's next step names (team_no_holder_for), so that a
    line never names what a plan then refuses. TeamPassing for what the hub cannot read now (its Google file, the
    first reading of its GitHub App). One of the product's own repositories is refused, as every grant of it is
    (grant_check); an MCP server that needs a key, or that signs in and is not connected (card_dead), would reach the
    new agent's session without the server; a repository needs a GitHub App that reaches it (team_repo_refusal)."""
    import door_targets
    phrase = resource_phrase(kind, what, team)
    if kind == "repo" and door_targets.vendor(what):
        return refusal_words.words("repo_vendor", {"repo": what})
    if not resource_known(kind, what, team):
        return f"The fleet does not hold {phrase}."
    if kind == "repo":
        return team_repo_refusal(what)
    if kind == "tool" and team_tool_keyed(what, team):
        pooled = team_tool_pool_step(what, team)
        if pooled:          # the pool gives its key: grant_access, and no card (team_tool_pool_step)
            return (f"{phrase[0].upper() + phrase[1:]} needs a key, which a plan's access does not give: leave it out "
                    f"of access. Once the agent is there, {pooled[0]}.")
        return (f"{phrase[0].upper() + phrase[1:]} needs a key, whose grant the owner's Mac signs: leave it out of "
                f"access. Once the agent is there, ask the owner with raise_needs_you (needs_access tool:{what}).")
    if kind == "tool" and ((team.get("mcp") or {}).get(what) or {}).get("auth") == "oauth" and mcp_saved()[1]:
        raise TeamPassing(f"The hub cannot read its file of MCP connections now, so it cannot tell that {phrase} is "
                          f"connected. Try again in a minute.", "the hub cannot read its MCP connections now")
    if kind == "tool" and card_dead(kind, what):
        return (f"{phrase[0].upper() + phrase[1:]} is not connected, so no session gets it: the owner connects it in "
                f"Founderizer first. Write the plan again after that.")
    if kind in ("gmail", "drive"):
        services, bad = google_services_now()
        if bad:
            raise TeamPassing(google_refusal(what, kind), "the hub cannot read its Google file now")
        if kind not in services.get(what, ()):
            return google_refusal(what, kind)
    return None


def team_repo_refusal(what):
    """Why no agent of a plan could use this repository now, or None: a session's token for it comes from the hub's
    GitHub App, or from the door's (github_reach_read), so a fleet with neither refuses it, and the App's reading must
    reach it; a repository's name alone is no proof that the fleet holds it. TeamPassing while the App has no reading
    yet (after a start, or a read that failed): the manager's call reads it before LOCK (GITHUB_REACH_WAIT)."""
    later = "Or leave it out of access, and give it with grant_access once the agent is there."
    try:
        app = github_app()
    except GitHubError:         # the App's file is there and wrong: as a reading that has not come
        raise TeamPassing(f"The hub cannot read its GitHub App now, so it cannot tell that it reaches {what}. Try "
                          f"again in a minute. {later}", "the hub cannot read its GitHub App now") from None
    if app is None and door_conf() is None:
        if isinstance(TEAM.get("door"), dict) and TEAM["door"].get("address"):
            # a door whose own file the hub cannot read now (door_conf): its tokens come back with that file
            raise TeamPassing(f"The hub cannot read its door's file now, so it cannot tell that the door reaches "
                              f"{what}. Try again in a minute. {later}", "the hub cannot read its door now")
        return (f"The fleet has no GitHub App, so no agent can use {what}. Ask the owner with raise_needs_you "
                f"(needs_access repo:{what}) to connect GitHub in Founderizer and choose {what}, then write the plan "
                f"again.")
    reach = github_reach()
    if reach is None:
        raise TeamPassing(f"The hub has no reading yet of what its GitHub App reaches, so it cannot tell that it "
                          f"reaches {what}. Try again in a minute. {later}", "the hub has not read its GitHub App yet")
    owner = what.split("/")[0]
    if github_reaches(what):
        return None
    if owner.lower() in reach["all"] and owner.lower() not in (reach.get("many") or ()):
        if github_repo_known(what)[0] != "missing":
            return None     # no list of the last minute (a door that cannot list): only a name that is missing is
            # refused, as the Needs-you area's rule says, so a plan never waits for a list that may not come
        return (f"GitHub lists no repository {what} of {owner}, whose every repository the fleet's GitHub App reaches: "
                f"it does not exist, or it is archived. Check its name, then write the plan again.")
    if owner.lower() in (reach.get("many") or ()):
        return None         # more than the hub reads: it cannot tell, and the token says it at the grant
    page = reach["pages"].get(owner) or reach["install"]
    return (f"The fleet's GitHub App does not reach {what}. Ask the owner with raise_needs_you (needs_access "
            f"repo:{what}) to add it{f' at {page}' if page else ' on GitHub'}, then write the plan again.")


def team_repo_owner_step(what):
    """True when the owner's step comes first for this repository (team_repo_refusal refuses it): an access card for it
    goes up. False while the hub cannot tell yet (TeamPassing), when the card's other answers stand."""
    try:
        return bool(team_repo_refusal(what))
    except TeamPassing:
        return False


def call_repos(name, args):
    """The repositories that a tool call names where the hub decides by the App's reading (github_repo_ahead, before
    LOCK): a plan's access (change_team), grant_access's resource, raise_needs_you's needs_access."""
    if name == "change_team":
        changes = args.get("changes") if isinstance(args, dict) else None
        return [str(x["resource"]).strip()[5:] for c in (changes if isinstance(changes, list) else [])
                if isinstance(c, dict) and isinstance(c.get("access"), list)
                for x in c["access"] if isinstance(x, dict) and isinstance(x.get("resource"), str)
                and x["resource"].strip().lower().startswith("repo:")]
    if name == "raise_needs_you":       # each repository of a Give, which names up to NEED_GIVE_MOST
        return [t[5:] for t in re.split(r"[\s,]+", str(args.get("needs_access") or "").strip())
                if t.lower().startswith("repo:")]
    if name == "grant_access":
        rid = str(args.get("resource") or "").strip()
        return [rid[5:]] if rid.lower().startswith("repo:") else []
    return []


def team_plan_ahead(nid):
    """Before the lock of an owner's press of a team card (phone_submit) and of a pass of team_plans_pressed:
    github_repo_ahead for each repository of the plan's access, so that its second check (team_repo_refusal) reads a
    list of the last minute where only the list decides (the coordinator's validator, P2: else each press after a quiet
    minute waits again, and nothing lists the repositories); and the search for logins of each owner file's content
    (piece (b)). The press and a pass after it call it before LOCK; the tick's pass (team_plans_retry) calls it under
    LOCK, where both steps skip their waits and their search."""
    plan = team_card(read_row("SELECT team_plan FROM needs WHERE id=?", (nid,)))
    github_repos_ahead(call_repos("change_team", {"changes": (plan or {}).get("changes") or []}))
    if not LOCK._is_owned():        # the tick's pass under LOCK: the check's bound decides there (piece (b))
        logins_search_ahead(*owner_file_contents_ahead((plan or {}).get("changes")))


def team_tool_keyed(name, team=None):
    """True for an MCP server whose session needs a key that the owner's Mac grants (MCPKeyGrants, GrantSigning): auth
    key or mint, or a program server's env, whether or not the catalog holds the key yet. A plan's access never gives
    one (team_add_access): its holder would start without the key, and the session would lack the server."""
    entry = tool_catalog(TEAM if team is None else team).get(name) or {}
    return bool(entry.get("custom") and (entry.get("auth") in ("key", "mint") or entry.get("env")))


def team_tool_pool_step(name, team=None):
    """(the manager's next step in words, True when the owner keeps the server itself) for one MCP server with a key
    (team_tool_keyed) whose every key the grantable pool gives, or None: a key of it that is not one API key of the
    catalog, or that stays the owner's (resource_standing None). A key of the pool needs no card: grant_access gives
    it, and the owner's Mac signs only the owner's own grants (MCPKeyGrants, GrantSigning). A mint server's key goes at
    use, because only the vault reads it; a key server's key and a program's at read. The words name each id that the
    grants take (the piece "the Manager saves an MCP server with a pool key", section 1, point 3)."""
    team = TEAM if team is None else team
    entry = tool_catalog(team).get(name) or {}
    needs = [(entry["mint"]["key"], "use")] if entry.get("mint") else \
        [(entry["bearer"], "read")] if entry.get("auth") == "key" and entry.get("bearer") else []
    needs += [(env, "read") for env in sorted(set((entry.get("env") or {}).values()))]
    keys = []
    for env, level in needs:
        refs = key_named(team, env)
        if len(refs) != 1 or resource_standing(f"secret:{refs[0]}", team) is None:
            return None
        keys.append(f"secret:{refs[0]} ({env}) at {level}")
    if not keys:
        return None
    said = key_names(keys)
    if resource_standing(f"tool:{name}", team) is not None:
        return f"give it tool:{name} at use and {said} with grant_access, from the pool", False
    return (f"give it {said} with grant_access, from the pool, and ask the owner with raise_needs_you (needs_access "
            f"tool:{name}) only for the server, which the owner keeps"), True


def team_no_holder_words(rids, team=None, later=None):
    """The manager's next step, while no worker or lead can hold anything (grant_fits), in the hub's line of a Connect
    or of a new MCP server and in a refusal of a grant or a card that nobody could take: the manager holds no app (the
    owner's card says "The fleet manager cannot use it"), so it proposes an agent for the work, and a plan's access
    gives the app to that agent with the owner's press (team_add_access). rids: what that access can name. later: a
    login or an MCP server with a key, which no plan gives: the agent gets it after its add, by grant_access from the
    pool or by the owner, whose Mac signs that grant. "" while a worker or a lead is there."""
    team = TEAM if team is None else team
    if any(grant_fits(n, {}, team) for n in team.get("agents") or {}):
        return ""
    gives = (f", with what the work needs of {' and '.join(rids)} in the new agent's access" if rids else
             f"; once it is there, give it {later} with grant_access, or, when the pool does not hold it, ask the owner "
             f"with raise_needs_you (needs_access {later}), whose Mac signs that grant" if later else "")
    return (f" You cannot use it, and the fleet has no agent yet that can: propose an agent for its work with "
            f"change_team{gives}. Ask the owner what the work is first only when the owner's words do not say it.")


def team_no_holder_for(rid, team=None):
    """team_no_holder_words for one resource of a grant, a card or a line: the plan's access names it only when a plan
    could give it now (team_access_refusal), and a login or an MCP server with a key gets the step after the add; ""
    for a resource that the fleet does not hold, a server, and anything that a plan refuses now."""
    team = TEAM if team is None else team
    if any(grant_fits(n, {}, team) for n in team.get("agents") or {}):
        return ""
    kind, what = resource_parts(rid)
    if kind == "secret" or kind == "tool" and team_tool_keyed(what, team):
        return team_no_holder_words([], team, later=rid) if resource_known(kind, what, team) else ""
    if kind not in TEAM_ADD_ACCESS_KINDS:
        return ""
    try:
        if team_access_refusal(team, kind, what):
            return ""
    except TeamPassing:
        return ""
    return team_no_holder_words([rid], team)


def profile_too_large(agent, sections):
    """True when the profile of these sections is larger than the owner's own profile save takes (ui_profile_save)."""
    return len(render_profile(agent, sections).encode()) > PROFILE_MAX


def profile_unknown_file(sections, plan=False):
    """The first path of these sections' Knowledge files that is not in the knowledge catalog, or None: the owner's
    own profile save refuses it (ui_profile_save), and so does a team plan. plan: a team plan's check, which raises
    TeamPassing when the catalog cannot be read now and the sections list a file, so that its card stays and a pressed
    plan tries again, and never says that a file is not there (lanes/a-knowledge-read-that-fails.md); the owner's
    save then answers 503 knowledge_unread (lanes/knowledge-list-on-a-failed-read.md)."""
    listed = next((knowledge_list(x["text"]) for x in sections if x["key"] == "knowledge_files"), [])
    entries = knowledge_entries()
    if listed and isinstance(entries, UnreadCatalog):
        if plan:
            raise TeamPassing(KNOWLEDGE_PASSING, KNOWLEDGE_PASSING_OWNER)
        raise Refusal(503, code="knowledge_unread")
    catalog = {k["path"] for k in entries}
    return next((p for p in listed if p not in catalog), None)


def team_manager_refusal():
    """Why the fleet manager may not write a plan now, or None. A manager that runs as the hub's own user could write
    the owner's press itself, so a card would bind nothing (manager_hub_user); and on the hub's own machine, until its
    helper has said which user it runs as, the hub cannot tell."""
    if manager_hub_user():
        return ("You run as the hub's own user account, so you could write the owner's press yourself, and a card "
                "would bind nothing. The hub has told the owner: a move to a user account of your own comes first.")
    mgr = manager_name()
    if (agents().get(mgr) or {}).get("machine") == (TEAM.get("hub") or {}).get("machine"):
        uid = (row_data("machine_status", "agent", mgr).get("access") or {}).get("uid")
        if not isinstance(uid, int) or isinstance(uid, bool):
            return ("The hub does not know yet which user account you run as on its own machine, so a card could bind "
                    "nothing: try again after your helper's next reading.")
    return None


def team_plan_effect(changes, name=None, shown=True, steps=False):
    """What a plan does, from the fleet as it stands, with no write: a TeamPassing for a change that cannot be made now
    but can later, a ToolError for one that cannot be made, else {team, files, job, after, details, options, names,
    said, digest, sizes, profiles, rev, access, steps}; steps=True: the owner's apps draw steps (owner API 1.404), so
    an add of 2 to STEPS_MOST names gets its card's two steps (team_card_steps), whose Details name no name; else steps
    is None. sizes: (role, characters before, after) of each profile that it changes; profiles: each profile change as
    profile_order reads it. name: the name that the owner pressed for the new agent of an add, which is the one name
    checked; without it every name is checked, and the first stands in. The digest is of the plan and of the facts that
    the card shows (the agents, people, accounts, access and files that it touches, and the value before of each field
    that it changes), never of the time, of the names' own state or of the rest of the fleet: a check at the press finds
    the same digest exactly when nothing that the card showed changed. shown=False: no card shows it (an order, F15), so
    its Details may be longer than a card shows."""
    rev = kit_revision(fresh=True)
    passing = team_unread()
    if not rev:
        raise passing
    try:
        team = team_view(rev)[0]
    except Refusal:
        raise passing from None
    before = json.loads(json.dumps(team))
    ctx = {"rev": rev, "team": team, "mgr": manager_name(), "name": name, "files": {}, "facts": [], "parts": [],
           "access": [], "said": [], "job": None, "names": [], "phrases": [], "sizes": [], "profiles": [],
           "after": {"profiles": False, "moved": [], "left": [], "removed": None, "added": None,
                     "browser_changed": []}, "steps": steps}
    makers = {"add": team_add, "remove": team_remove, "profile": team_profile, "settings": team_settings,
              "lines": team_lines, "owner_file": team_owner_file}
    for c in changes:
        makers[c["kind"]](ctx, c)
    try:
        validate_team(ctx["team"])
    except ValueError as e:
        raise ToolError(f"The plan would leave team.json invalid: {e}") from None
    if ctx["team"] == before and all(git_blob(rev, p) == data for p, data in ctx["files"].items()):
        raise ToolError("The plan changes nothing: the fleet is like that already.")
    details = "\n\n".join(["**Access this change gives**\n\n" + ("\n".join(f"- {x}" for x in ctx["access"]) or
                                                                 "- None.")] + ctx["parts"])
    if shown:
        team_details_fit(details)
    digest = hashlib.sha256(json.dumps([changes, ctx["facts"]], sort_keys=True, ensure_ascii=False,
                                       default=str).encode()).hexdigest()
    return {"team": ctx["team"], "files": ctx["files"], "job": ctx["job"], "after": ctx["after"], "details": details,
            "options": team_plan_options(ctx), "names": ctx["names"], "said": ctx["said"], "digest": digest,
            "sizes": ctx["sizes"], "profiles": ctx["profiles"], "rev": rev, "access": ctx["access"],
            "steps": team_card_steps(ctx) if team_card_stepped(ctx) else None}


def team_card_stepped(ctx):
    """True when a plan's card has steps (owner API 1.404): the owner's apps draw them (team_plan_effect's steps), and
    it adds an agent of 2 to STEPS_MOST names. One name, or apps that do not draw steps: the card of before."""
    return bool(ctx.get("steps")) and 2 <= len(ctx["names"]) <= STEPS_MOST


def team_card_steps(ctx):
    """The two steps of a team card (owner API 1.404), as need_steps_given gives steps: Add, the one yes with no name
    and No, which ends the card; then Name, "Which name?", the names as the owner's apps write them, the first
    recommended, as the plan marks its first name (owner API 1.269)."""
    yes = team_plan_options(ctx, named=False)
    names = [agent_name(n, (ctx.get("team") or {}).get("agents") or {}) for n in ctx["names"]]
    return [{"label": "Add", "question": None, "options": yes, "recommended": yes[0], "ends": ["No"]},
            {"label": "Name", "question": "Which name?", "options": names, "recommended": names[0], "ends": []}]


def team_details_fit(details):
    """The refusal of a plan whose Details a card cannot show whole."""
    if len(details) > TEAM_PLAN_DETAILS_CHARS:
        raise ToolError(f"The card cannot show this plan whole: its Details are {len(details)} characters, and a card "
                        f"shows {TEAM_PLAN_DETAILS_CHARS}. Split it into plans that the owner decides one after the "
                        f"other.")


def team_plan_options(ctx, named=True):
    """The card's options, each in at most NEED_OPTION_CHARS characters, and No: one yes for each name of a new agent,
    else one yes. named=False: the one yes of a card with steps (owner API 1.404), whose add names no name, because the
    owner presses the name at the next question, and no title, which the card's title says: "add it on <server><apps>",
    else "add it<apps>", as his pictures B and P draw it. A yes names an add or a removal first, whatever the order of
    the plan, because those are what a press does that the owner most needs to see, and then, after "; also", each other
    change in words, never as a count (the owner, 26 November 2026, of "Yes: add nico, ..., and 1 more change": "what do
    you mean by "1 more change"??? very confusing!"). The first words that fit: the first change's longest words with
    the long words of the rest, then with their short words, then its shorter words in the same two ways; else its
    longest words that fit with "; also more under Details", which always fits. Equal short words of two changes say it
    once ("change 2 knowledge files"). An agent is named as the owner's apps name it (agent_name, with the owner's
    spelling)."""
    phrases = sorted(ctx["phrases"], key=lambda p: p[0])     # stable: the rest in the plan's order
    add = ctx.get("add_phrase")
    tail = "; also more under Details"

    def joined(words):
        return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]

    def shorts(rest):
        words = [p[2] for p in rest]
        return [f"change {words.count(w)} knowledge files" if w == "change a knowledge file" and words.count(w) > 1
                else w for i, w in enumerate(words) if w not in words[:i]]

    def yes(heads, rest):
        if not rest:
            tries = heads
        else:
            tries = [f"{h}; also {joined(r)}" for h in heads for r in ([p[1] for p in rest], shorts(rest))] + \
                [f"{h}{tail}" for h in heads]
        return next((f"Yes: {w}" for w in tries if len(f"Yes: {w}") <= NEED_OPTION_CHARS),
                    f"Yes: {heads[-1]}{tail if rest else ''}"[:NEED_OPTION_CHARS])
    if ctx["names"]:
        add_to = ctx["after"]["added"]
        agents_now = (ctx.get("team") or {}).get("agents") or {}
        # each yes says what it does: the apps that the press gives its new agent too (team_add_access)
        kinds = [resource_parts(rid)[0] for rid, _ in add_to.get("access") or []]
        said = [one if kinds.count(k) == 1 else f"{kinds.count(k)} {many}"
                for k, one, many in (("gmail", "Gmail", ""), ("drive", "Drive", ""), ("tool", "an MCP server",
                                     "MCP servers"), ("repo", "a repository", "repositories")) if k in kinds]
        apps = f", with {', '.join(said[:-1]) + ' and ' + said[-1] if len(said) > 1 else said[0]}" if said else ""
        rest = [p for p in phrases if p is not add]
        if not named:
            return [yes([f"add it on {add_to['server']}{apps}", f"add it{apps}"], rest), "No"]
        return [yes([f"add {agent_name(n, agents_now)}, {add_to['title']}, on {add_to['server']}{apps}",
                     f"add {agent_name(n, agents_now)} on {add_to['server']}{apps}",
                     f"add {agent_name(n, agents_now)}{apps}"], rest)
                for n in ctx["names"]] + ["No"]
    return [yes([phrases[0][1], phrases[0][2]], phrases[1:]), "No"]


def joined_names(names):
    """Names in a sentence: "Scout", "Scout and Nova", "Scout, Nova and Lia"."""
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def team_lines(ctx, c):
    """A change of reporting lines: each agent that it names becomes a worker or a lead under the manager or a lead,
    with save_lines' own rules (check_lines, LEADS_READY, no new role while the agent has open tasks)."""
    team, mgr = ctx["team"], ctx["mgr"]
    given = c.get("lines")
    if not isinstance(given, list) or not given:
        raise ToolError("lines lists each agent whose line changes, with agent, role (worker or lead) and reports_to "
                        "(a lead, or nothing for the manager).")
    out, before = [], []
    for line in given:
        n = line.get("agent") if isinstance(line, dict) else None
        if not isinstance(n, str) or set(line) - {"agent", "role", "reports_to"}:
            raise ToolError("Each line has agent, role (worker or lead) and reports_to (a lead, or nothing for the "
                            "manager).")
        a = team["agents"].get(n)
        if a is None:
            raise ToolError(f"There is no agent {n or '(none given)'}.")
        if n == mgr:
            raise ToolError("The manager's own line does not change: it reports to nobody.")
        role, up = line.get("role", a.get("role")), line.get("reports_to") or None
        if role not in ("worker", "lead"):
            raise ToolError(f"The role of {n} is worker or lead.")
        if role == "lead" and not LEADS_READY:
            raise ToolError("Leads are not available in this fleet yet: keep it a worker.")
        if up is not None and not isinstance(up, str):
            raise ToolError(f"reports_to of {n} is the name of a lead, or nothing for the manager.")
        old = (a.get("role"), a.get("reports_to") or None)
        if (role, up if up != mgr else None) == old:
            raise ToolError(f"The line of {n} is that one already.")
        if role != old[0] and read_row(f"SELECT 1 FROM tasks WHERE owner=? AND {OPEN_TASK} LIMIT 1", (n,)):
            raise TeamPassing(f"{team_said_role(team, n)} has open tasks, so its role does not change now.",
                              f"{team_said_role(team, n)} has open tasks now")
        a["role"] = role
        if up in (None, mgr):
            a.pop("reports_to", None)
        else:
            a["reports_to"] = up
        before.append([n, old[0], old[1]])
        if role != old[0]:
            ctx["after"]["moved"].append(n)
        out.append(f"- {team_said_role(team, n)} reports to {team_said_role(team, up or mgr)}" +
                   (f", and is a {role} now (it was a {old[0]})" if role != old[0] else "") +
                   f". Before: it reported to {team_said_role(team, old[1] or mgr)}.")
    try:
        check_lines({x: (y.get("role"), y.get("reports_to")) for x, y in team["agents"].items()})
    except ValueError as e:
        raise ToolError(str(e)) from None
    ctx["facts"].append(["lines", before])
    ctx["parts"].append("**Reporting lines**\n\n" + "\n".join(out))
    ctx["said"].append("changed the reporting lines of " + ", ".join(x[0] for x in before))
    # the words of the line change: the new role when it changes, and whom each agent reports to (the readers of 27
    # November 2026: "make Scout report to Manager" hid that Scout became a lead)
    ups = {team["agents"][x[0]].get("reports_to") or mgr for x in before}
    roles = [(x[0], team["agents"][x[0]]["role"], x[1]) for x in before]
    if len(before) == 1:
        n, role, was = roles[0]
        up, said = next(iter(ups)), team_said_role(team, roles[0][0])
        moved = (before[0][2] or mgr) != up
        words = (f"make {said} a {role}" + (f" under {team_said_role(team, up)}" if moved else "") if role != was else
                 f"make {said} report to {team_said_role(team, up)}")
    elif len(ups) == 1 and all(role == was for _, role, was in roles):
        words = (f"make {joined_names([team_said_role(team, n) for n, _, _ in roles])} report to "
                 f"{team_said_role(team, next(iter(ups)))}")
    else:
        words = f"change the reporting lines of {len(before)} agents"
    ctx["phrases"].append((1, words, "change the reporting lines"))


def team_remove(ctx, c):
    """A removal, with remove_agent's own checks (remove_refusal) on the team as the plan leaves it so far, and two
    more: an agent that holds servers through the door, whose incidents would have no holder, and one whose duties
    have open cases, which would stay open with nobody. An open task, an open case and a busy server pass by
    themselves (TeamPassing)."""
    team, mgr, rev = ctx["team"], ctx["mgr"], ctx["rev"]
    n = c.get("agent")
    a = team["agents"].get(n) if isinstance(n, str) else None
    if a is None:
        raise ToolError(f"There is no agent {n or '(none given)'}.")
    if n == mgr:
        raise ToolError("The manager stays in the fleet: no plan removes it.")
    role = team_said_role(team, n)
    # the card's title names the agent and its role beside it, as the owner's apps draw an entry of its own (F16)
    title = " ".join(str(a.get("title") or (agents().get(n) or {}).get("title") or "").split())
    server, serviced = removal_server(team, n)
    refused = remove_refusal(team, n)
    if refused:
        if read_row("SELECT 1 FROM tasks WHERE (owner=? OR requester=?) AND state NOT IN ('completed','failed',"
                    "'rejected','canceled') LIMIT 1", (n, n)):
            raise TeamPassing(str(refused), f"{role} has open tasks now")
        newest = read_row("SELECT state, agent FROM server_jobs WHERE server=? ORDER BY id DESC LIMIT 1",
                          (server,)) if serviced else None
        if newest and newest["state"] in JOB_OPEN and newest["agent"] != n:
            raise TeamPassing(str(refused), f"{server} runs another job now")
        raise ToolError(str(refused))
    if a.get("servers"):
        raise ToolError(f"{role} holds servers through the door ({', '.join(sorted(a['servers']))}). Their incidents "
                        f"need a holder: give them to another agent first.")
    cases = read_row("SELECT COUNT(*) n FROM duty_cases c JOIN responsibilities r ON r.id=c.responsibility WHERE "
                     "r.agent=? AND r.state!='retired' AND c.state='open'", (n,))["n"]
    if cases:
        raise TeamPassing(f"The duties of {role} have {cases} open case{'s' if cases > 1 else ''}: close them, or give "
                          f"its duties to another agent (set_duty), first.", f"{role} has open cases now")
    people = [r["person"] for r in read_rows("SELECT person FROM person_agents WHERE agent=? ORDER BY person", (n,))]
    names = {r["id"]: r["name"] for r in read_rows("SELECT id, name FROM people")} if people else {}
    accounts = sorted(aid for aid, acc in (team.get("chat_apps") or {}).items()
                      if isinstance(acc, dict) and acc.get("agents") == [n])
    held = ([f"GitHub {r} ({v})" for r, v in sorted((a.get("repos") or {}).items())] +
            [f"{GOOGLE_NAMES.get(s, s)} ({x.get('level')})" for s, x in sorted((a.get("google") or {}).items())
             if isinstance(x, dict)] + ([f"Drive {drive_folder_words(n, team)}"] if drive_folder_words(n, team) else
                                        []) + [f"the MCP server {t}" for t in sorted(a.get("tools") or [])])
    door = team.get("door") if isinstance(team.get("door"), dict) else {}
    keys = sorted(k for k, x in (door.get("credentials") or {}).items()
                  if isinstance(x, dict) and n in (x.get("agents") or []))
    gitops = sorted(r for r, x in (door.get("gitops") or {}).items()
                    if isinstance(x, dict) and n in (x.get("agents") or []))
    duties = [duty_name(r["text"]) for r in read_rows("SELECT text FROM responsibilities WHERE agent=? AND "
                                                      "state!='retired' ORDER BY id", (n,))]
    ctx["team"] = removed_team(team, n)
    try:
        ctx["files"].update(removed_files(rev, n))
    except Refusal:     # its profile or its skills, which git does not give now (removed_files): the card stays
        raise team_unread() from None
    ctx["job"] = {"kind": "remove", "server": server, "agent": n} if serviced else None
    ctx["after"].update(removed={"agent": n, "entry": a, "server": server, "serviced": serviced}, profiles=True,
                        left=accounts)
    ctx["facts"].append(["remove", n, a, people, accounts, duties, keys, gitops])
    where = (f"its service, its files and its OS user on {server}; " if serviced else
             f"nothing on {server}, which has no server service, so its files there stay; " if server else "")
    ctx["parts"].append(
        f"**Remove {role}{f' ({title})' if title and not role_holds_name(n, title) else ''}**\n\n"
        f"- What goes: {where}its profile, skills, notes, lessons, standing items, reminders and wake-up rules; your "
        f"chat with it." + (f" Its duties retire: {'; '.join(duties)}." if duties else " It holds no duty.") + "\n"
        f"- What stays: its tasks, its results and its costs. Its name stays taken.\n"
        f"- People who write to it: {', '.join(names.get(p) or f'person {p}' for p in people) or 'none'}.\n"
        f"- Chat accounts of its own, which leave with it: {', '.join(accounts) or 'none'}.\n"
        f"- Access of its own that ends: {', '.join(held) or 'none'}." +
        (f"\n- The door: it leaves the keys {', '.join(keys) or 'none'} and the GitOps repositories "
         f"{', '.join(gitops) or 'none'}; a key or a repository that only it used has no agent after it."
         if keys or gitops else ""))
    ctx["said"].append(f"removed {n}")
    ctx["phrases"].append((0, f"remove {role} and its service on {server}" if serviced else f"remove {role}",
                           f"remove {agent_name(n, team['agents'])}"))


def team_add(ctx, c):
    """A new agent, with add_server_agent's own checks (add_server_refusal, new_agent_refusal), on a Linux server whose
    last reading shows memory for one more agent, with a runtime that an agent of the fleet is signed in to now, and a
    whole profile that the owner's own profile save takes and that gives no login. A busy or silent server, too little
    memory and no signed-in runtime pass by themselves (TeamPassing)."""
    team, mgr = ctx["team"], ctx["mgr"]
    server, names, title = c.get("server"), c.get("names"), c.get("title")
    runtime, role, up = c.get("runtime"), c.get("role") or "worker", c.get("reports_to") or None
    tags = c.get("expertise") or []
    refused = first_plan_access_refusal(c.get("access"))
    if refused:                 # before the server's checks, which can pass by themselves
        raise ToolError(refused)
    if not isinstance(names, list) or not 1 <= len(names) <= TEAM_PLAN_NAMES or \
            len(set(map(str, names))) != len(names) or \
            not all(isinstance(x, str) and AGENT_NAME.match(x) for x in names):
        raise ToolError(f"names is 1 to {TEAM_PLAN_NAMES} different names of a-z, 0-9 and -, each starting with a "
                        f"letter: the owner presses one.")
    if not isinstance(title, str) or not title.strip():
        raise ToolError("title is the new agent's role title, as the owner's apps name it, for example Customer "
                        "Support.")
    title = title.strip()
    if runtime not in TEAM_ADD_RUNTIMES:
        runs = " or ".join(f"{runtime_label(name)} ({name})" for name in TEAM_ADD_RUNTIMES)
        raise ToolError(f"A plan adds an agent that runs {runs}, which the owner signs in to. An agent on an "
                        f"account with a key, or on a model server, the owner adds in Founderizer, because the "
                        f"owner's Mac signs its key's grant.")
    if not isinstance(server, str) or server not in server_names(team):
        raise ToolError(f"There is no server {server or '(none given)'}.")
    if server_kind_of(team, server) == "mac":
        raise ToolError(f"{server} is a Mac, which runs one agent as its desktop account: a new agent there is the "
                        f"owner's to add in Founderizer.")
    refused = add_server_refusal(team, server)
    if refused:
        last = read_row("SELECT state FROM server_jobs WHERE server=? ORDER BY id DESC LIMIT 1", (server,))
        reading = server_reading(server, [])
        serviced = read_row("SELECT 1 FROM server_keys WHERE server=?", (server,))
        if serviced and last and last["state"] in JOB_OPEN:
            raise TeamPassing(str(refused), f"{server} runs another job now")
        if serviced and (reading is None or reading["stale"]):
            raise TeamPassing(str(refused), f"{server} has sent no reading for ten minutes")
        raise ToolError(str(refused))
    free, total = server_free_memory(server), server_memory_total(server)
    if free is not None and free < TEAM_ADD_FREE and total is not None and \
            total <= TEAM_ADD_FREE + (TEAM_ADD_BESIDE if server_agents(server, team) else 0):
        raise ToolError(f"{server} can never take one more agent: it has {gb(total)} GB of memory in all, and an agent "
                        f"needs {gb(TEAM_ADD_FREE)} GB free beside what runs there. Ask the owner with raise_needs_you "
                        f"(reason money) for a bigger server, or for another one, and say what the agent is for.")
    if free is None or free < TEAM_ADD_FREE:
        raise TeamPassing(f"{server} has no room for one more agent now: its last reading shows "
                          f"{'no memory figures' if free is None else f'{gb(free)} GB of memory free'}, and an agent "
                          f"needs {gb(TEAM_ADD_FREE)} GB. Choose another server, or ask the owner for one.",
                          f"{server} has too little free memory now")
    if not any(signed_in_now(x, runtime) is True for x, y in team["agents"].items() if y.get("runtime") == runtime):
        raise TeamPassing(f"No agent of the fleet is signed in to {runtime_label(runtime)} now, so the hub cannot tell "
                          f"that the owner has an account for it: choose the runtime of an agent that works now.",
                          f"no agent of the fleet is signed in to {runtime_label(runtime)} now")
    if role not in ("worker", "lead") or (role == "lead" and not LEADS_READY):
        raise ToolError("role is worker or lead.")
    if up is not None and (not isinstance(up, str) or (team["agents"].get(up) or {}).get("role") not in
                           ("manager", "lead")):
        raise ToolError("reports_to is a lead, or nothing for the manager.")
    for n in [ctx["name"]] if ctx["name"] in names else names:
        if n in team["agents"]:
            raise ToolError(f"An agent named {n} is in the fleet already.")
        refused = new_agent_refusal(team, server, n, up, None)
        if refused:
            raise ToolError(f"The name {n}: {refused}")
        clash = role_clash(n, title, team["agents"])
        if clash:
            raise ToolError(clash)
    try:
        sections = profile_sections(c.get("profile"))
    except ValueError as e:
        raise ToolError(f"profile is the new agent's whole profile, as sections {{key, title, text}}: {e}") from None
    if any(s["key"] == "logins" for s in sections):
        raise ToolError("A plan gives no login through a profile: leave out the section Logins it may use, and grant "
                        "a login from the pool (grant_access) once the agent is there.")
    chosen = ctx["name"] if ctx["name"] in names else names[0]
    unknown = profile_unknown_file(sections, plan=True)
    if profile_too_large(chosen, sections) or unknown:
        raise ToolError(f"The owner's own profile save would refuse this profile: "
                        f"{f'{unknown} is not in the knowledge catalog' if unknown else 'it is larger than 32 KiB'}.")
    access = team_add_access(team, c)
    here = server_agents(server, team)
    entry = server_agent_entry(team, chosen, server, runtime, role, up if up and up != mgr else None, None)
    entry["title"] = title
    if tags:
        entry["expertise"] = tags
    for _, kind, what, level in access:     # in the plan's one commit, as the owner's own grant writes it
        resource_hold_set(entry, kind, what, level)
    team["agents"][chosen] = entry
    ctx["files"][f"profiles/{chosen}.md"] = render_profile(chosen, sections).encode()
    ctx["job"] = {"kind": "install", "server": server, "agent": chosen, "runtime": runtime}
    ctx["names"] = list(names)
    ctx["after"].update(added={"agent": chosen, "server": server, "runtime": runtime, "title": title,
                               "access": [[rid, level] for rid, _, _, level in access]}, profiles=True)
    reads = next((knowledge_list(s["text"]) for s in sections if s["key"] == "knowledge_files"), [])
    ctx["access"].append(f"The new agent's Tools: {', '.join(entry.get('can') or []) or 'none'}, as every new agent "
                         f"gets them.")
    for _, kind, what, level in access:
        phrase = resource_phrase(kind, what, team)
        ctx["access"].append(f"The new agent gets {phrase} ({GRANT_LEVEL_WORDS.get(level, level)}), which your yes "
                             f"gives it.")
    if reads:
        ctx["access"].append(f"The new agent reads these owner files: {', '.join(reads)}.")
    ctx["facts"].append(["add", server, here, tags, title, runtime, role, up])
    whole = "\n\n".join((f"**{s['title']}.**\n\n{s['text']}" if BLOCK_START.match(s["text"]) else
                         f"**{s['title']}.** {s['text']}") for s in sections)
    ctx["parts"].append(
        f"**Add {title} on {server}**\n\n" +
        # owner API 1.404: a card with steps names no name in its Details: the owner presses it at the question Name
        ("" if ctx.get("steps") and 2 <= len(names) <= STEPS_MOST else
         f"- Its name: the one that you press ({', '.join(names)}).\n") +
        f"- Server: {server}, with {len(here)} agent{'' if len(here) == 1 else 's'} now and "
        f"{gb(free)} GB of memory free.\n"
        f"- AI: {runtime_label(runtime)}. After your yes it installs. Then its page in Founderizer asks for your "
        f"sign-in, and checks and starts it.\n"
        f"- It is a {role}, and it reports to {team_said_role(team, up or mgr)}." +
        (f"\n- Its expertise: {', '.join(tags)}." if tags else "") +
        "\n- Its whole profile:\n\n" + team_quote(whole))
    ctx["said"].append(f"added {chosen} on {server}")
    ctx["add_phrase"] = (0, f"add {chosen}, {title}, on {server}", f"add {chosen}")
    ctx["phrases"].append(ctx["add_phrase"])        # the yes of each name names its own (team_plan_options)


def section_same(a, b):
    """True when two profile sections are one: the same key, and for a free section (other) the same title."""
    return a["key"] == b["key"] and (a["key"] != "other" or a["title"].strip().rstrip(".").casefold() ==
                                     b["title"].strip().rstrip(".").casefold())


def team_profile(ctx, c):
    """A change of an agent's profile: the sections that the plan gives replace the ones of the same key (of the same
    title, for "other"), an empty text removes one, and the rest stays, from the version whose SHA-256 the manager
    read. The section "Logins it may use" never changes here, and the owner's own profile save must take the result."""
    team, rev = ctx["team"], ctx["rev"]
    n = c.get("agent")
    if not isinstance(n, str) or n not in team["agents"]:
        raise ToolError(f"There is no agent {n or '(none given)'} whose profile a plan can change.")
    try:
        view = profile_view(n, rev, strict=True)    # a read that failed is no profile with another SHA-256
    except KitUnread:
        raise team_unread() from None
    if view["sha256"] is None or c.get("base_sha256") != view["sha256"]:
        raise ToolError(f"The profile of {team_said_role(team, n)} is not the version that you read: read "
                        f"profiles/{n}.md again, and give its SHA-256 as base_sha256.")
    given = c.get("sections")
    if not isinstance(given, list) or not given or not all(isinstance(s, dict) and set(s) == {"key", "title", "text"}
                                                         and all(isinstance(s[k], str) for k in s) for s in given):
        raise ToolError("sections lists the sections that change, each {key, title, text}; an empty text removes a "
                        "section that is not required.")

    same = section_same
    old = [dict(s) for s in view["sections"]]
    merged = [dict(s) for s in old]
    for s in given:
        at = next((i for i, x in enumerate(merged) if same(x, s)), None)
        if not s["text"].strip():
            if at is None:
                raise ToolError(f"The profile of {n} has no section {s['title']} to remove.")
            del merged[at]
        elif at is None:
            merged.append(dict(s))
        else:
            merged[at] = dict(s)
    try:
        sections = profile_sections(merged)
    except ValueError as e:
        raise ToolError(f"The profile of {n} would be invalid: {e}") from None
    logins = [next((x["text"].strip() for x in group if x["key"] == "logins"), None) for group in (old, sections)]
    if logins[0] != logins[1]:
        raise ToolError("A plan does not change the section Logins it may use: grant a login from the pool "
                        "(grant_access), or ask the owner for a new one (request_secret).")
    unknown = profile_unknown_file(sections, plan=True)
    if profile_too_large(n, sections) or unknown:
        raise ToolError(f"The owner's own profile save would refuse this profile: "
                        f"{f'{unknown} is not in the knowledge catalog' if unknown else 'it is larger than 32 KiB'}.")
    page = reviewer_page_refusal(n, sections)
    if page:
        raise ToolError(f"The owner's own profile save would refuse this profile: {page}.")
    new = render_profile(n, sections).encode()
    if new == git_blob(rev, f"profiles/{n}.md"):
        raise ToolError(f"The profile of {n} has these sections already: nothing changes.")
    ctx["files"][f"profiles/{n}.md"] = new
    ctx["after"]["profiles"] = True
    role = team_said_role(team, n)
    ctx["sizes"].append((role, len(view["text"]), len(new.decode())))     # for the manager's answer (t_change_team)
    ctx["profiles"].append({"agent": n, "role": role, "text": view["text"], "sections": old, "new": new})
    reads = [set(next((knowledge_list(x["text"]) for x in group if x["key"] == "knowledge_files"), []))
             for group in (old, sections)]
    if reads[1] - reads[0]:
        ctx["access"].append(f"{role} reads these owner files too: {', '.join(sorted(reads[1] - reads[0]))}.")
    out = []
    for s in sections + [x for x in old if not any(same(x, y) for y in sections)]:
        was = next((x["text"] for x in old if same(x, s)), None)
        now_ = next((x["text"] for x in sections if same(x, s)), None)
        if was != now_:
            out.append(f"*{s['title']}*\n\n" + team_section_change(was, now_))
    opening = MANAGER_OPENING if n == ctx["mgr"] else "Written by the owner. Agents cannot change it."
    if opening not in view["text"]:     # a profile from before the hub's words for its opening: the save writes them
        out.append(f"*Its opening* becomes the hub's words:\n\n{team_quote(opening)}")
    ctx["parts"].append(f"**The profile of {role}**\n\n" + "\n\n".join(out) +
                        f"\n\nIt takes effect at the start of the next session of {role}.")
    ctx["facts"].append(["profile", n, view["sha256"]])
    ctx["said"].append(f"changed the profile of {n}")
    ctx["phrases"].append((1, f"change the profile of {role}", f"change the profile of {agent_name(n, team['agents'])}"))


def team_settings(ctx, c):
    """A change of an agent's role title, expertise or Browser capability, as the owner's settings write them
    (save_agent_settings)."""
    team = ctx["team"]
    n = c.get("agent")
    a = team["agents"].get(n) if isinstance(n, str) else None
    if a is None:
        raise ToolError(f"There is no agent {n or '(none given)'}.")
    if not any(k in c for k in ("title", "expertise", "browser")):
        raise ToolError("A change of the kind settings gives title, expertise, browser or a combination.")
    runs = RUNTIME_CAN.get(a.get("runtime"), set())
    base_can = list(a["can"]) if isinstance(a.get("can"), list) else [x for x in ("shell", "web") if x in runs]
    had_browser = "browser" in base_can
    before_hosts = list(a.get(WEB_HOSTS) or [])
    before = [a.get("title"), list(a.get("expertise") or []), had_browser, before_hosts, a.get("machine")]
    role = team_said_role(team, n)
    out, parts, changed_browser = [], [], None
    if "title" in c:
        if not isinstance(c["title"], str) or not c["title"].strip():
            raise ToolError("title is one line of 1 to 60 characters.")
        clash = role_clash(n, c["title"].strip(), team["agents"])
        if clash:
            raise ToolError(clash)
        if c["title"].strip() != before[0]:
            a["title"] = c["title"].strip()
            out.append(f"- Role title: {a['title']}. Before: {before[0] or 'none'}.")
            parts.append("title")
    if "expertise" in c:
        tags = c["expertise"]
        if not isinstance(tags, list) or not all(isinstance(x, str) for x in tags):
            raise ToolError("expertise is a list of up to 8 tags of a-z, 0-9 and -.")
        if tags != before[1]:
            if tags:
                a["expertise"] = tags
            else:
                a.pop("expertise", None)
            out.append(f"- Expertise: {', '.join(tags) or 'none'}. Before: {', '.join(before[1]) or 'none'}.")
            parts.append("expertise")
    if "browser" in c:
        want = c["browser"]
        if not isinstance(want, bool):
            raise ToolError("browser is true or false.")
        if a.get("role") not in ("worker", "lead"):
            raise ToolError(f"{role} is the fleet manager and has no Browser capability.")
        machine = a.get("machine")
        kind = server_kind_of(team, machine)
        if want:
            if kind == "linux":
                refused = browser_box_refusal(team, n, machine)
                if refused:
                    raise ToolError(str(refused))
                why = lifecycle.linux_browser_refusal(dict(a, can=base_can))
                if why:
                    raise ToolError(f"{role} cannot use a browser on {machine}: {why}.")
                if service_user_agents([n]):
                    raise ToolError(f"{role} runs as {machine}'s service user and needs an OS user of its own for a "
                                    f"browser.")
            elif kind == "mac":
                if "browser" not in runs and not app_server_task(a, "browser"):
                    raise ToolError(f"{role} runs on {runtime_label(a.get('runtime'))}, which has no browser on "
                                    f"{machine}.")
            else:
                raise ToolError(f"{role} runs on {machine}, which has no browser.")
        if want != had_browser:
            if want:
                a["can"] = [x for x in CAPABILITIES if x in set(base_can) | {"browser"}]
                if kind == "mac" and "browser" in runs:
                    start = a.get("start") or ""
                    if "{chrome}" not in start and "{settings}" in start:
                        a["start"] = start.replace("{settings}", "{chrome} {settings}", 1)
                dropped_hosts = False
                if a.get(WEB_HOSTS) and web_hosts_refusal(a):
                    a.pop(WEB_HOSTS, None)
                    dropped_hosts = True
                out.append(f"- Browser: On (Chrome on {machine}). Before: Off." +
                           (" Its web host list is removed." if dropped_hosts else ""))
                ctx["access"].append(f"{role} gets Browser (Chrome on {machine}): it can act on each site where it is "
                                     f"signed in.")
                if dropped_hosts:
                    ctx["access"].append(f"{role}'s web host list is removed because a browser opens every host.")
            else:
                a["can"] = [x for x in base_can if x != "browser"]
                out.append("- Browser: Off. Before: On.")
            changed_browser = want
            ctx["after"]["browser_changed"].append([n, want])
            parts.append("browser")
    if not parts:
        if "browser" in c and "title" not in c and "expertise" not in c:
            raise ToolError(f"{role} already has Browser {'on' if had_browser else 'off'}: nothing changes.")
        raise ToolError(f"{role} has this title and this expertise already: nothing changes.")
    ctx["facts"].append(["settings", n, before])
    ctx["parts"].append(f"**{role}**\n\n" + "\n".join(out))
    if parts == ["browser"]:
        verb = "on" if changed_browser else "off"
        ctx["said"].append(f"turned {verb} Browser for {n}")
        ctx["phrases"].append((1, f"turn {verb} Browser for {role}",
                               f"turn {verb} Browser for {agent_name(n, team['agents'])}"))
    else:
        ctx["said"].append(f"changed the settings of {n}" if "browser" in parts else
                           f"changed the title or the expertise of {n}")
        long_phrase = (f"change the title of {role}" if parts == ["title"] else
                       f"change the expertise of {role}" if parts == ["expertise"] else
                       f"change the title and expertise of {role}" if set(parts) == {"title", "expertise"} else
                       f"change the settings of {role}")
        ctx["phrases"].append((1, long_phrase, f"change the settings of {agent_name(n, team['agents'])}"))


# The pairs (SHA-256 of an owner file's bytes before, SHA-256 of the new text as the hub saves it) whose key check
# passed in a change of a team plan (team_owner_file). The card's sweep (under LOCK), the press and each pass of the
# steps (under kit_lock) check the same change again, and the check is a function of the pair alone (the coordinator's
# validator, S1 of 28 November 2026: up to 0.85 s for each change, each minute while a card is open). A pair is kept
# only after its check passed, and a pair that failed is not kept. The oldest pair goes first.
TEAM_KEY_PASSED = collections.OrderedDict()
TEAM_KEY_PASSED_MOST = 64

# The most pairs of equal items that the diff of a team card's change compares (team_diff_ops). difflib's matcher
# costs about that count of pairs, and more, and the card's sweep runs it under LOCK each minute: 20,000 pairs take at
# most about 0.1 s on a Mac. Measured on 28 November 2026: 100,000 pairs of one repeated paragraph took 0.2 s to
# 0.4 s, a 1 MiB text of them about a minute, and 16,000 lines of two alternating words, half of a profile's 32 KiB,
# 1.9 s; distinct paragraphs, as files have them, give few pairs (2,000 of them: 0.001 s). A part of at most
# TEAM_DIFF_SMALL cells (its items before times its items after) is compared whatever its pairs: the worst shape of
# that size took 0.14 s, and a small file of many separators keeps its short diff (its security reader's round 2: 150
# entries with "---" between them, the first and the last changed, showed 896 paragraphs in place of 4).
TEAM_DIFF_PAIRS = 20000
TEAM_DIFF_SMALL = 100000
# And the most cells of the part that the matcher compares (its items before times its items after): distinct items in
# another order give few pairs and still work that grows with that product (its fit reader's round 2: 20,000 distinct
# paragraphs swapped two by two took 13.5 s). 4,000,000 cells of that shape took 0.12 s on a Mac.
TEAM_DIFF_CELLS = 4000000


def team_diff_ops(old, new, cut=None):
    """Opcodes in difflib's form of two lists (the paragraphs or the lines of a team card's change), at a bounded cost.
    Two lists within the bound below go to the matcher whole, so the opcodes are difflib's own (the order check reads
    them line by line, and a cut of a shared start and end aligns repeated lines in another way: the reader of 28
    November 2026 found 23% of small lists with other opcodes). Past it, the items that both lists share at their start
    and at their end are equal with no search, and the matcher compares only the rest, while the pairs of equal items in
    it (an item of the one list and an equal item of the other) are at most TEAM_DIFF_PAIRS and its cells (its items
    before times its items after) at most TEAM_DIFF_CELLS, or its cells at most TEAM_DIFF_SMALL. Past that, the rest is
    one change, whole before and whole after (the fit reader of the knowledge key fix, S2 of 28 November 2026: a text of
    repeated paragraphs held LOCK for a minute), and `cut`, a list when the caller gives one, gets True: a caller that
    must not judge such a change line by line (profile_order_change) reads it there."""
    import difflib

    def fits(a, b):
        counts, cells = collections.Counter(b), len(a) * len(b)
        return cells <= TEAM_DIFF_SMALL or cells <= TEAM_DIFF_CELLS and sum(counts[x] for x in a) <= TEAM_DIFF_PAIRS
    if old == new:                  # no search, and the same opcodes as the matcher's
        return [("equal", 0, len(old), 0, len(new))] if old else []
    if fits(old, new):
        return difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
    head = 0
    while head < len(old) and head < len(new) and old[head] == new[head]:
        head += 1
    tail = 0
    while tail < len(old) - head and tail < len(new) - head and old[-1 - tail] == new[-1 - tail]:
        tail += 1
    a, b = old[head:len(old) - tail], new[head:len(new) - tail]
    ops = [("equal", 0, head, 0, head)] if head else []
    if fits(a, b):
        ops += [(op, i1 + head, i2 + head, j1 + head, j2 + head)
                for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()]
    else:
        ops.append(("replace", head, head + len(a), head, head + len(b)))
        if cut is not None:
            cut.append(True)
    if tail:
        ops.append(("equal", len(old) - tail, len(old), len(new) - tail, len(new)))
    return ops


def team_owner_file(ctx, c):
    """A change of one of the owner's own knowledge files (knowledge/owner/), as knowledge_replace writes it: its new
    text under its own title and Source lines, from the version whose SHA-256 the manager read. Every agent that reads
    it is named first in the Details, because one file steers all of them."""
    rev, team = ctx["rev"], ctx["team"]
    path, text = c.get("path"), c.get("text")
    if not isinstance(path, str) or knowledge_scope(path) != "owner" or not path.endswith(".md"):
        raise ToolError("path is an owner file: knowledge/owner/<name>.md.")
    # The catalog first: while it cannot be read, knowledge_replaced refuses with 503 knowledge_unread, and a file that
    # it lists but git does not give now is a read that failed, not a file that is gone. A plain ToolError would close
    # the owner's card at the press and at the sweep; TeamPassing keeps it, also for that 503 when the catalog stops
    # being readable between this read and knowledge_replaced's (lanes/knowledge-list-on-a-failed-read.md).
    catalog = knowledge_entries()
    if isinstance(catalog, UnreadCatalog):
        raise TeamPassing(KNOWLEDGE_PASSING, KNOWLEDGE_PASSING_OWNER)
    before = git_blob(rev, path)
    if before is None:
        if any(k["path"] == path for k in catalog):
            raise TeamPassing(KNOWLEDGE_PASSING, KNOWLEDGE_PASSING_OWNER)
        raise ToolError(f"There is no owner file {path}.")
    if c.get("base_sha256") != hashlib.sha256(before).hexdigest():
        raise ToolError(f"{path} is not the version that you read: read it again, and give its SHA-256 as "
                        f"base_sha256.")
    if not isinstance(text, str) or not text.strip():
        raise ToolError("text is the owner file's whole new text, under its own title and Source lines.")
    # The size first, in the form that the hub saves (knowledge_content measures it so), before the key check: that
    # check reads the whole text, here under LOCK, and nothing else bounds a plan's text before this line (the
    # coordinator's validator, M1 of 28 November 2026: 16 MiB held LOCK for 35 s). A text of more than twice the
    # limit in code points is refused before any pass over it: its saved form is within the limit only when most of it
    # is line ends or whitespace at its two ends, which no owner file needs.
    most = KNOWLEDGE_LIMITS["owner"][1]
    saved = knowledge_saved_text(text) if len(text) <= 2 * most else None
    if saved is None or len(saved.strip().encode("utf-8", "surrogatepass")) > most:
        raise ToolError(f"The new text is larger than {most // MIB} MiB of Markdown, the most that an owner file "
                        f"holds.")
    # the text as the hub saves it (knowledge_replaced), so a control character cannot hide a key from the check
    pair = (hashlib.sha256(before).hexdigest(), hashlib.sha256(saved.encode("utf-8", "surrogatepass")).hexdigest())
    if pair in TEAM_KEY_PASSED:
        TEAM_KEY_PASSED.move_to_end(pair)
    elif set(key_parts(saved)) - set(key_parts(before.decode("utf-8", "replace"))):
        # every agent that reads the file reads it on its own machine (owner API 1.335): a key goes into the vault
        raise ToolError("The new text holds what looks like a key, and every agent that reads this file would read it. "
                        "Leave the key out: a key goes into the vault with request_secret, and the file names it by its "
                        "variable. If it is no key, ask the owner to save the text from the app.")
    else:
        TEAM_KEY_PASSED[pair] = True
        while len(TEAM_KEY_PASSED) > TEAM_KEY_PASSED_MOST:
            TEAM_KEY_PASSED.popitem(last=False)
    try:
        # the content with no search, then its search as one string, which team_plan_search_ahead and team_plan_ahead
        # made before LOCK: never a large one here (piece (b)), and one budget for the whole plan (ctx)
        content = knowledge_replaced(path, before, text, search=False)
        logins_or_passing(content.decode(), spent=ctx)
        if secret_hit(content.decode()):
            raise Refusal(422, code="login_as_text")
    except Refusal as e:
        if getattr(e, "extra", {}).get("code") == "knowledge_unread":
            raise TeamPassing(KNOWLEDGE_PASSING, KNOWLEDGE_PASSING_OWNER) from None
        raise ToolError(str(e)) from None
    ctx["files"][path] = content
    try:        # a profile that git does not give now would drop its agent from the readers, and so change the digest
        readers = sorted(knowledge_readers(path, rev, strict=True))
    except KitUnread:
        raise team_unread() from None
    ctx["access"].append(f"The owner file {path} steers every agent that reads it: "
                         f"{', '.join(team_said_role(team, r) for r in readers) or 'none'}.")
    old = [p for p in before.decode("utf-8", "replace").split("\n\n", 2)[2].strip().split("\n\n") if p.strip()]
    new = [p for p in content.decode("utf-8", "replace").split("\n\n", 2)[2].strip().split("\n\n") if p.strip()]
    out = []
    for op, i1, i2, j1, j2 in team_diff_ops(old, new):          # bounded: it runs under LOCK at the sweep
        if op != "equal":
            out.append("Before:\n\n" + (team_quote("\n\n".join(old[i1:i2])) if i2 > i1 else "> (none)") +
                       "\n\nAfter:\n\n" + (team_quote("\n\n".join(new[j1:j2])) if j2 > j1 else "> (removed)"))
    ctx["parts"].append(f"**The owner file {path}**\n\n" + "\n\n".join(out))
    ctx["facts"].append(["owner_file", path, hashlib.sha256(before).hexdigest(), readers])
    ctx["said"].append(f"changed {path}")
    ctx["phrases"].append((1, f"change the knowledge file {path.rsplit('/', 1)[-1]}", "change a knowledge file"))


# F15 pieces 1 and 2 (the owner, 22 November 2026: "This should happen autoamtically under the hood with no impact at
# all for the user", and his answer F15-1, "Yes, for each line of a free section", to the move of a line "into that
# agent's duty or skill" when "the line stands there word for word": "agents need freedom managing their own
# learnings"; ~/dev/founderizer-plans/owner-feedback-2026-11-22/F15-analysis.md, 6.1 to 6.3, and the area's reads). A
# plan of the manager's whose changes are all of the kind profile, none of them of the manager's own profile, is an
# ORDER when each change only takes pieces out of the free sections (key other) of a profile in the hub's own form, or
# puts back, each at its place, pieces that an earlier order took out of the same section, and changes nothing else:
# each other section, its title and its text, are the same, and each piece that stays is one of before, unchanged and
# in its order. A piece is what the two rules of order_pieces make one, in the profile and in the place: an item of a
# flat list that is the whole section, or a whole paragraph, and nothing where a line opens others. Each piece that
# leaves stands word for word as a piece of one place of that agent's work, under a heading with its section's own
# title (profile_order_places, order_stands), so the title travels with it. The hub makes an order at
# once, with no card and no word to the owner (profile_order_make), and keeps a record of each piece, the line before
# it and its place (profile_orders), which the owner reads (GET /ui/profile-orders). A plan that only takes lines out
# and misses is refused, with its reason and no card (the rule: never a card for a shorter profile), unless the owner's
# own newest message asks for it (profile_order_ask): then it is a card for the owner's press. Any other plan is a card.
# What the code cannot see: a line that opens others with no sign of it (no ":", no heading, a whole sentence), and a
# paragraph that refers to the one before it ("This does not apply to ..."). And a place can change after the order
# (C6): its holder writes it, and a session that began
# with the older profile can take a moved line out of its duty or skill, because RULES.md says to take out what the
# profile says. The record says whether the place still holds the piece, and the way back is the record's.
ORDER_ITEM = re.compile(r"([-*+]|\d{1,9}\.)[ \t]+(?=\S)")               # an item's plain mark, at no indent
ORDER_MOVES = ("-", "*", "+")   # the marks of a list whose items move: a numbered item is a step of a sequence
# "a)", "(b)", "1a.", "iv.", "A:" and "[x]" before the words: a mark of a list in another form
ORDER_COUNTED = re.compile(r"(?i)[(\[]?(?:\d{0,3}[^\W\d_]|[ivxlcdm]{1,5})[.):\]](?:\s|$)")
ORDER_OPENS, ORDER_CLOSES = "\"'“”‘’«»([`*_", "\"'“”‘’«»)]`*_ \t"
ORDER_HEADING = re.compile(r" {0,3}(#{1,6})(?:[ \t]+(.*))?$")
ORDER_FENCE = re.compile(r"\s*(`{3,}|~{3,})")
PROFILE_ORDER_SAID = 80         # characters of a line that the manager's answer quotes
# characters of a start's details that a hub line before a duty's words can take: a question about a report (about
# 1,800 with its longest question), the closed cases that cover a ticket, the time that a session set for a case
PROFILE_ORDER_ROOM = 2000
PROFILE_ORDER_NONE = ("The hub did not make this order, and raised no card: {why} Never raise a card to make a profile "
                      "shorter.{ask}")
PROFILE_ORDER_ASK = (" A line that the owner wants gone, and that no place holds, leaves by a card: give the plan with "
                     "ask, the M-<n> of the newest message that the owner typed to you in Founderizer, when it asks "
                     "for that.")
PROFILE_ORDER_HANDS = ("app", "device")     # an owner's message that opens the card route: typed in Founderizer
# the wait of an order while an earlier order's record waits for the hub's last write of a profile (KIT_PUSHED), which
# the next write of team.json or a profile, or the hub's next start (settle_kit_push), settles
PROFILE_ORDER_WAITS = ("An earlier order still waits for its record, because the hub's last write of a profile has not "
                       "settled, so nothing changed. The hub's next save of a profile or of the team, or its next "
                       "start, settles it: give the plan again then.")


def order_item(line):
    """(its plain mark, its words) of a line that is an item of a list at no indent, else None: "1." for each number."""
    m = ORDER_ITEM.match(line)
    return ("1." if m.group(1)[0].isdigit() else m.group(1), line[m.end():]) if m else None


def order_word(words):
    """True when these words begin with a word: one with a letter in it, which starts (after quotes, brackets or bold
    marks) with a letter, a digit, "/", "~/", "$", "@" or ".", and which is no mark of a list in another form. So "•",
    "–", "→", "✅", "1)", "a)", "[ ]", "#", ">", "|" and a bare number begin no words: a rule of what a line may begin
    with, not a list of known marks."""
    first = (words.lstrip(ORDER_OPENS).split() or [""])[0]
    return bool(first) and (first[0].isalpha() or first[0] in "0123456789/$@." or first[:2] == "~/") and \
        any(c.isalpha() for c in first) and not ORDER_COUNTED.match(words)


def order_plain(line):
    """True for a line outside each list: no indent, one line for each reader, and it begins with a word."""
    return not line[:1].isspace() and line.splitlines() == [line] and not order_item(line) and order_word(line)


def order_opener(block):
    """The line of this block (lines with no empty line between them) that opens others, or None: a heading ("#"), a
    line all in bold or italics, a line that ends with ":", or a block outside a list that ends no sentence."""
    for line in block:
        words = (order_item(line.strip()) or ("", line.strip()))[1]
        if words[:1] == "#" or words[:1] in "*_" and words[-1:] in "*_" or \
                words.rstrip(ORDER_CLOSES)[-1:] in (":", "："):
            return line
    end = block[-1].rstrip(ORDER_CLOSES)
    return None if order_item(block[-1].strip()) or end[-1:] in (".", "!", "?", "。", "！", "？") else block[-1]


def order_key(lines):
    """The words of a piece, as an order compares it: each of its lines without its indent and its plain mark, as
    plain_words gives it."""
    return tuple(plain_words((order_item(x.strip()) or ("", x))[1]) for x in lines)


def order_pieces(text):
    """The text of one section, of a profile or of a place, as pieces: ([(its lines, its key or None, the line where
    it ends, its block)], the line that opens others or None). A piece with a key is what an order may take out, put
    back, or find in a place; one with no key it never moves. THE TWO RULES, the same for all three:
    (1) An item of a flat list that is the whole section is a piece: the section is that one block, each of its lines
    an item with the same mark "-", "*" or "+", at no indent, whose words begin with a word. A numbered item is a step
    of a sequence, and never moves. (2) A line outside a list is a part of its paragraph, and only the whole paragraph
    is a piece: a block between empty lines or the section's edges, each line of it at no indent and beginning with a
    word, with no list right before or after it. And in a section with a line that opens others (order_opener) nothing
    is a piece. So a piece never leaves what opens it, nothing that stays gets another opener, no paragraph loses the
    list that it speaks of, and each other form (an opener with its items, a nested list, another mark, a table, a
    quote, code) stays whole, by construction. Spaces at the end of a line do not count."""
    blocks, block = [], []
    for i, line in enumerate(str(text or "").replace("\r\n", "\n").split("\n") + [""]):
        if line.strip():
            block.append((i, line.rstrip()))
        elif block:
            blocks.append(block)
            block = []
    texts = [[line for _, line in b] for b in blocks]
    opener = next(filter(None, map(order_opener, texts)), None)
    out = []
    for n, (b, lines) in enumerate(zip(blocks, texts)):
        items = [order_item(x) for x in lines]
        after = n + 1 == len(texts) or order_plain(texts[n + 1][0])
        if len(texts) == 1 and all(items) and len({mark for mark, _ in items}) == 1 and items[0][0] in ORDER_MOVES \
                and all(order_word(words) and x.splitlines() == [x] for x, (_, words) in zip(lines, items)):
            out += [([x], None if opener else order_key([x]), i, n) for i, x in b]      # rule 1
        else:
            whole = not opener and all(map(order_plain, lines)) and after and (n == 0 or order_plain(texts[n - 1][-1]))
            out.append((lines, order_key(lines) if whole else None, b[-1][0], n))       # rule 2
    return out, opener


def order_text(pieces, drop=()):
    """The text of these pieces (order_pieces) without the ones whose indexes are in `drop`: the lines of each block as
    they were, and one empty line between two blocks. Two texts that give the same are the same in form and words."""
    blocks = {}
    for k, (lines, _, _, block) in enumerate(pieces):
        if k not in drop:
            blocks.setdefault(block, []).extend(lines)
    return "\n\n".join("\n".join(b) for b in blocks.values())


def order_title(title):
    return plain_words(str(title or "").strip(" \t#.:*_`"))


def order_place(text, name=None):
    """The pieces that a place holds (order_pieces, for each of its sections by itself): {title: {key: the line where
    it ends}}, by the words of a heading (or of a profile's title line, **...**) that stands under no other one. A
    piece of a profile's section stands in a place only under that section's own title (order_stands), so that the
    title, which can open the section ("Never."), travels with it, and no heading of the place says another thing of
    it. One first line stands over none of the parts after it: "# <name>", the skill's own name (`name`, its "-" read
    as a space), which names the part right under it alone. Any other first line "# ...", and each one of a duty, is a
    heading like the others ("# Things you never do" over "## Work" holds nothing under "work"). The words under no
    heading hold none, and neither does a part right after a line that opens others."""
    lines = str(text or "").replace("\r\n", "\n").split("\n")
    first = next((i for i, line in enumerate(lines) if line.strip()), None)
    parts, path, fence = [[(), 0, []]], [], None
    for i, line in enumerate(lines):
        code, head, bold = ORDER_FENCE.match(line), ORDER_HEADING.match(line), SECTION_LINE.match(line)
        if fence:
            fence = None if code and line.strip().strip(fence[0]) == "" and line.strip().startswith(fence) else fence
        elif code:
            fence = code.group(1)
        elif head or bold:
            level = len(head.group(1)) if head else 7
            title = order_title(head.group(2) if head else bold.group(1))
            if i == first and level == 1 and name is not None and title == order_title(name.replace("-", " ")):
                parts.append([(title,), i + 1, []])
                continue
            path = [x for x in path if x[0] < level] + [(level, title)]
            own = bold.group(2) if bold and not head else ""
            parts.append([tuple(t for _, t in path), i if own else i + 1, [own] if own else []])
            continue
        parts[-1][2].append(line)
    held, opened = {}, False
    for path, start, part in parts:
        pieces, opener = order_pieces("\n".join(part))
        if len(path) == 1 and not opened:
            for _, key, end, _ in pieces:
                if key is not None:
                    held.setdefault(path[0], {}).setdefault(key, start + end)
        opened = bool(pieces) and bool(order_opener(pieces[-1][0])) if opener else False
    return held


def order_stands(held, title, key):
    """The line where a place (order_place) holds this piece of a profile's section, under that section's own title,
    or None."""
    return held.get(order_title(title), {}).get(key)


def order_shorter(was, now_):
    """True when these free sections ({title: section}) only lose lines, by the words of their lines alone: such a plan
    is never a card (a shorter profile), also when it is no order because it changes the form of what stays."""
    def words(section):
        return [order_key([line])[0] for line in section["text"].split("\n") if line.strip()]
    for title, section in now_.items():
        left = iter(words(was[title]) if title in was else ())
        if not all(x in left for x in words(section)):
            return False
    return sum(len(words(s)) for s in now_.values()) < sum(len(words(s)) for s in was.values())


def profile_order_duty(r):
    """The pieces that the duty row r holds as a place (order_place): of an active duty, while a managed watch of it
    runs (DUTY_WATCHES), whose task is the only one that carries a duty's words (watch_details: an attached rule and a
    typed report carry none), and only up to the part that the start of such a task shows (TASK_DETAILS_CHARS of its
    details in one line, less PROFILE_ORDER_ROOM for a hub line that some case tasks put first). None of a duty whose
    words a task session wrote after reads of outside text (duty_save), nor of one whose count nobody knows: a duty of
    before this release, until a save of its words writes the count (NULL)."""
    if not r or r["state"] != "active" or r["outside_reads"] is None or r["outside_reads"] or \
            not any(t["state"] == "active" for t in duty_watches_read(r["id"], managed=True)):
        return {}
    lines, used, seen = r["text"].split("\n"), len(" ".join(duty_task_head(r).split())), None
    for i, line in enumerate(lines):           # the details in one line, as the start counts them (task_itself)
        used += len(" ".join(line.split())) + 1 if line.strip() else 0
        if used > TASK_DETAILS_CHARS - PROFILE_ORDER_ROOM:
            seen = i
            break
    seen = len(lines) if seen is None else seen
    return {title: {key: end for key, end in held.items() if end < seen}
            for title, held in order_place(r["text"]).items()}


def profile_order_skill(agent, rev, name):
    """The pieces that the agent's skill `name` holds as a place at the commit rev (order_place of its SKILL.md after
    the front matter). None of a skill that the owner gave (skill_is_given), whose words the agent does not change, nor
    of one written after reads of outside text, which a start marks "weigh it". A read that git does not answer passes
    by itself (team_unread)."""
    given = skill_is_given(agent, name, rev)
    try:
        data = kit_file(rev, f"{SKILLS}/{agent}/{name}/SKILL.md")
    except KitUnread:
        raise team_unread() from None
    if given is None:
        raise team_unread()
    text = (data or b"").decode("utf-8", "replace")
    if given or skill_front(text, "outside-reads"):
        return {}
    return order_place(text.split("\n---", 1)[1] if text.startswith("---") and "\n---" in text else text, name)


def profile_order_places(agent, rev):
    """Where a piece that leaves the profile of `agent` may stand, each (its name, the pieces that it holds, its ref for
    the record): the duties of the agent that bring their words to its sessions (profile_order_duty), and the skills of
    its own (profile_order_skill), at the commit `rev`. Only these, which the owner's yes of F15-1 names: each is
    changed by the agent, its line above or the owner (claim C6). No owner file and not RULES.md, which a release
    changes, nor a shared knowledge file, notes, lessons, standing items or another agent's duty. An agent whose Shell
    box is off reads no file in its sessions, so its skills are none."""
    out = [(f"the duty {rref(r['id'])} ({duty_name(r['text'])})", profile_order_duty(r), {"duty": r["id"]})
           for r in read_rows("SELECT * FROM responsibilities WHERE agent=? AND state='active' ORDER BY id", (agent,))]
    if not shell_off(agent):
        code, tree, _ = git_kit("ls-tree", "-r", "-z", "--name-only", rev, "--", f"{SKILLS}/{agent}/")
        if code != 0:
            raise team_unread()
        shape = re.compile(rf"{re.escape(SKILLS)}/{re.escape(agent)}/({SKILL_NAME})/SKILL\.md")
        out += [(f"the skill {m.group(1)}", profile_order_skill(agent, rev, m.group(1)), {"skill": m.group(1)})
                for m in map(shape.fullmatch, tree.split("\0")) if m]
    return [x for x in out if x[1]]


def profile_order_still(agent, lines, rev, cache):
    """For the owner's page (profile_orders_view): for each line of an order that left, in their order, True when its
    place still holds it now, with the others of its section in the same order, and is still a place; False when it
    does not; None when the hub cannot read the place now. cache: the places read for this page, by agent and ref (two
    agents can have a skill of one name)."""
    ends = []
    for x in lines:
        ref, at = x.get("ref") or {}, (agent, json.dumps(x.get("ref"), sort_keys=True))
        if at not in cache:
            try:
                if "duty" in ref:
                    r = read_row("SELECT * FROM responsibilities WHERE id=? AND agent=?", (ref["duty"], agent))
                    cache[at] = profile_order_duty(r)
                elif "skill" in ref and not shell_off(agent):
                    cache[at] = profile_order_skill(agent, rev, ref["skill"])
                else:
                    cache[at] = {}
            except ToolError:
                cache[at] = None
        ends.append((at, None if cache[at] is None else
                     order_stands(cache[at], x["section"], order_key(x["line"].split("\n")))))
    out = []
    for i, (at, end) in enumerate(ends):
        mates = [(k, e) for k, (a, e) in enumerate(ends)
                 if a == at and e is not None and lines[k]["section"] == lines[i]["section"]]
        out.append(None if cache[at] is None else end is not None and
                   all(e <= end if k < i else e >= end for k, e in mates))
    return out


def profile_order_back(agent):
    """The pieces that earlier orders took out of the profile of `agent` and that no order put back, each with the line
    that stood just before it in its section (None for the first): a Counter of (section title, piece, before). Not of
    an order that the owner's own save, a press or another write of the profile came after (profile_orders_ended)."""
    left = collections.Counter()
    for r in read_rows("SELECT lines FROM profile_orders WHERE agent=? AND owner_saved IS NULL AND message IS NULL "
                       "ORDER BY id", (agent,)):     # rule A's orders have a way back of their own (profile_order_undo)
        for x in json.loads(r["lines"]):
            left[(x["section"], x["line"], x.get("after"))] += 1 if x["way"] == "out" else -1
    return +left


def profile_orders_ended(agent):
    """Under LOCK or in a turn of the hub's writes: ends the way back (owner_saved) of each order of the agent after
    which the configuration ref changed its profile by anything but a later order: the owner's own save, a press of a
    plan, a rename. The profile is then the owner's word again. Read from git, and not from the write itself: a stop of
    the hub between the owner's commit and this leaves the end to the owner's retry (save_profile), to the next order,
    or to the next start (profile_orders_repair). False when git did not answer for an order: that order's way back is
    then not known, and not ended (an order refuses until git answers, profile_order_make). The record of an order that
    a stop cut off comes first (profile_order_land); a fault of it is logged and never stops the caller, the owner's
    own save among them: the next pass tries it again."""
    try:
        profile_order_land()        # the commit of an order whose record a stop cut off is an order's too
    except Exception as e:          # pylint: disable=broad-except
        log("hub", f"the record of an order that a stop cut off waits: {type(e).__name__}: {e}")
    rows = read_rows("SELECT id, commit_after, owner_saved FROM profile_orders WHERE agent=?", (agent,))
    made, rev, known = {r["commit_after"] for r in rows}, kit_revision(fresh=True), True
    for r in rows:
        if r["owner_saved"] is None:
            code, out, _ = git_kit("rev-list", f"{r['commit_after']}..{rev}", "--", f"profiles/{agent}.md") \
                if rev else (1, "", "")
            if code != 0:
                known = False
            elif not made.issuperset(out.split()):
                q("UPDATE profile_orders SET owner_saved=? WHERE id=? AND owner_saved IS NULL", (now(), r["id"]))
    return known


def profile_order_head(agent, text):
    """True when the words of a profile before its first section are the ones that the hub writes there itself
    (render_profile): its title line and its opening. A write of the profile renders it again, and so it keeps no
    other word there."""
    lines = text.replace("\r\n", "\n").split("\n")
    first = next((i for i, line in enumerate(lines) if SECTION_LINE.match(line)), len(lines))
    opening = MANAGER_OPENING if agent == manager_name() else "Written by the owner. Agents cannot change it."
    return plain_words("\n".join(lines[:first])) == plain_words(f"# Profile: {agent}\n\n{opening}")


def profile_order_change(p, was, now_, rev):
    """(lines, miss, words) of one profile of a plan whose free sections go from `was` to `now_` ({title: section}): the
    lines of its record, the words of the first thing that no order may do (or None), and True when the plan gives
    this profile a word or a form that is neither of before nor a piece that comes back by the rules. A line that
    leaves takes its piece with it whole (order_pieces); what stays is checked whole, by its text (order_text). A
    section whose lines are past team_diff_ops' bound has no line judged by itself: its miss says so, and the plan is
    never an order (profile_order: a shorter profile is refused, as F15 keeps it off a card; any other is a card)."""
    n, lines, miss, words, places, back = p["agent"], [], None, False, None, profile_order_back(p["agent"])
    for title in list(was) + [t for t in now_ if t not in was]:
        (before, opener), (after, _) = (order_pieces(x[title]["text"] if title in x else "") for x in (was, now_))
        a = [(k, line) for k, piece in enumerate(before) for line in piece[0]]
        b = [(k, line) for k, piece in enumerate(after) for line in piece[0]]
        gone, came, first, cut = collections.Counter(), collections.Counter(), {}, []
        ops = team_diff_ops([x for _, x in a], [x for _, x in b], cut)
        if cut:
            return lines, (f"the lines of {title} in the profile of {p['role']} repeat so often that the hub cannot "
                           f"tell which ones leave: take out the lines of one place of that section in each "
                           f"plan."), True
        for op, i1, i2, j1, j2 in ops:
            if op != "equal":
                gone.update(k for k, _ in a[i1:i2])
                came.update(k for k, _ in b[j1:j2])
                for k, line in a[i1:i2]:
                    first.setdefault(k, line)
        out = {k for k in gone if gone[k] == len(before[k][0])}
        into = {k for k in came if came[k] == len(after[k][0])}
        if set(came) != into or order_text(before, out) != order_text(after, into):
            words = True                    # a word or the form of what stays
        seen = collections.Counter(x for piece in after for x in piece[0])     # once for the section, not per piece
        for k in sorted(into):              # C4: only a piece that an order took out, just after the one line before
            prior = after[k - 1][0][-1] if k else None
            once = prior is None or seen[prior] == 1
            text = "\n".join(after[k][0])
            if after[k][1] is None or back[(title, text, prior)] < 1 or not once:
                words = True
            else:
                back[(title, text, prior)] -= 1
                lines.append({"section": title, "line": text, "way": "back", "after": prior})
        last = {}                           # a place's name -> the line of it where the piece before ends
        for k in sorted(gone):
            said = (f"the line \"{clip(first[k].strip(), PROFILE_ORDER_SAID)}\" of {title} in the profile of "
                    f"{p['role']} ")
            place = None
            if before[k][1] is None:
                miss = miss or said + "leaves by no order: " + (
                    f"\"{clip(opener.strip(), PROFILE_ORDER_SAID)}\" can open other lines of that section." if opener
                    else "only an item of a list with \"-\", \"*\" or \"+\" that is the whole section and a whole "
                         "paragraph with no list right before or after it do; a numbered item is a step of a "
                         "sequence.")
            elif k not in out:
                miss = miss or said + "is a part of a paragraph that stays: only the whole paragraph leaves."
            else:
                if places is None:
                    places = profile_order_places(n, rev)
                place = next(((name, ref, order_stands(held, title, before[k][1])) for name, held, ref in places
                              if order_stands(held, title, before[k][1]) is not None), None)
                if place is None:           # C5: the owner's line would be lost
                    own = "" if shell_off(n) else " or an own skill"
                    miss = miss or said + (
                        f"stands in no place of that agent: a duty whose running check or clock watch brings its "
                        f"words to it{own}, under a heading \"{title}\", as a paragraph of its own or an item of a "
                        f"list that is the whole part, where no line opens others. A duty's part that a start cuts, a "
                        f"duty whose words no session saved since this release, what was written after reads of "
                        f"outside text" +
                        (" and a skill that the owner gave are none. Move it there word for word first (set_duty, or a "
                         "task that writes a skill)" if own else " and each skill (its sessions read no file) are "
                         "none. Move it there word for word first (set_duty)") + ", or leave it in the profile.")
                elif place[2] < last.get(place[0], place[2]):
                    miss = miss or said + (f"stands in {place[0]} before a line that it follows in the profile. Give "
                                           f"that place the lines in their order first.")
                else:
                    last[place[0]] = place[2]
            if k in out:
                lines.append({"section": title, "line": "\n".join(before[k][0]), "way": "out",
                              "after": before[k - 1][0][-1] if k else None, "place": place[0] if place else None,
                              "ref": place[1] if place else None})
    return lines, miss, words


def profile_order(giver, effect, owner_asked=False, ask_why=None):
    """What a plan whose changes are all of the kind profile (team_plan_effect's `profiles`) is: ("order", moves), a
    list of {agent, role, size_before, size_after, lines, base, file}; ("refuse", the manager's words) for a plan that
    only takes lines out of free sections and misses (profile_order_change), also one whose head is not the hub's,
    which a write would lose (F15, the area's second reader, finding 5: such a card rang the owner's Mac for a shorter
    profile); or ("card", None) for each other plan, which is a card as before, and for a miss when `owner_asked`: the
    owner's own newest message asks for the plan (profile_order_ask), so the owner's press decides it. The head stays a
    refusal then too: a press would take the owner's words there away, and no Details show it. ask_why: why the plan's
    `ask` opens no card. The take-back of an order of rule A comes first, and a plan that is a card here goes to rule A
    (profile_order_words), whose order, refusal or card it is then."""
    back = profile_order_words(giver, effect, back_only=True)
    if back[0] == "order":
        return back
    moves, refused, lost, card = [], None, None, False
    for p in effect["profiles"]:
        n, old, new_text = p["agent"], p["sections"], p["new"].decode("utf-8")
        new = parse_profile(new_text)
        was = {s["title"]: s for s in old if s["key"] == "other"}
        now_ = {s["title"]: s for s in new if s["key"] == "other"}
        if n == giver or [s for s in old if s["key"] != "other"] != [s for s in new if s["key"] != "other"] or \
                len(was) != len([s for s in old if s["key"] == "other"]) or \
                len(now_) != len([s for s in new if s["key"] == "other"]) or \
                any(profile_key(t) != "other" for t in list(was) + list(now_)):
            # C7; C2 and C3, access and the owner's decisions; two free sections of one title; and a second section
            # with a title of the owner's decisions, which parse_profile reads as a free one (round 3, finding 6)
            card = True
            continue
        lines, miss, words = profile_order_change(p, was, now_, effect["rev"])
        if words and order_shorter(was, now_):      # never a card for a shorter profile
            miss = miss or (f"the profile of {p['role']} only loses lines, and what stays changes its form: each item, "
                            f"each paragraph and each empty line between them stays as it is.")
        elif words or not lines:
            card = True                             # a plan of another shape: the owner's press
            continue
        if not profile_order_head(n, p["text"]):
            lost = lost or (f"the profile of {p['role']} has words before its first section that are not the hub's "
                            f"own, and a write of it would lose them. Leave this profile as it is.")
        refused = refused or miss
        moves.append({"agent": n, "role": p["role"], "size_before": len(p["text"]), "size_after": len(new_text),
                      "lines": lines, "base": hashlib.sha256(p["text"].encode()).hexdigest(), "file": p["new"]})
    if card:
        return profile_order_words(giver, effect)
    if lost:
        return "refuse", PROFILE_ORDER_NONE.format(why=lost, ask="")
    if refused and not owner_asked:
        return "refuse", PROFILE_ORDER_NONE.format(why=refused, ask=f" {ask_why}, so your ask opens no card."
                                                   if ask_why else PROFILE_ORDER_ASK)
    return ("card", None) if refused else ("order", moves)


def profile_order_ask(agent, ref):
    """(the owner's message, None) when `ask` of a plan names the one message that opens the card route of a plan that
    misses: the newest one that the owner typed to the manager in a Founderizer app themselves (an M-<n>, a message and
    no answer, the hand app or device, no connected app and no chat app) that the manager read and no press of Stop
    names. Else (None, why it opens no card), or (None, None) with no ask. The hub reads the message's row, not what
    it asks for: the owner's press decides."""
    if ref in (None, ""):
        return None, None
    found = ASK_REF.match(str(ref))
    row = read_row("SELECT u.* FROM ui_requests u JOIN events e ON e.id=u.event_id WHERE u.recipient=? AND "
                   "u.kind='message' AND u.need_id IS NULL AND u.hand IN (?,?) AND u.connection IS NULL AND "
                   f"u.origin IS NULL AND e.read_at IS NOT NULL AND {NOT_STOPPED} ORDER BY u.event_id DESC LIMIT 1",
                   (agent, *PROFILE_ORDER_HANDS))
    if row and found and row["event_id"] == int(found.group(1)):
        return row, None
    return None, (f"{str(ref).strip()[:40]} is not the newest message that the owner typed to you in Founderizer "
                  f"themselves")


# The area Needs-you and the manager, cards that the owner decided already (~/dev/founderizer-plans/
# owner-cards-he-decided-2026-11-28/design.md, version 5; the owner, 28 November 2026: "I keep receiving cards and
# cards.. we need a way to set it up so all agents have what they need once and for all!"). Rule A: a plan of the
# manager's whose one new line in a profile is the hub's frame and whole sentences of the owner's newest message about
# that agent is an order, with no card (profile_order_words). Rule B: a team card whose profile moved goes onto the new
# profile with the same edits, or closes (team_plan_rebase). Rule C: after the owner's No, the same change is refused
# until a newer message of the owner's names the agent (team_plan_said_no). A profile line opens no access: grants,
# logins and owner files stay where they are, and "Must ask first" stays as the owner wrote it.
ORDER_GUARDS = frozenset(
    "never not no none nothing nobody nor cannot only unless except without ask avoid forbidden refuse "
    "nunca jamás ni nada nadie solo sólo solamente sin salvo excepto pregunta preguntar pregunte evita "
    "prohibido".split())        # a line with one of these words leaves a profile only at the owner's press (2.5)
ORDER_WORD = re.compile(r"\w+(?:'\w+)*")
# each quotation mark that opens a span, with the marks that close it; a closing mark with no mark that opened it
# opens a span with no pair, to the end of the message. The apostrophe ' and its curly form are no quotation mark.
ORDER_QUOTES = {'"': '"', "“": "“”", "„": "“”", "‘": "’", "«": "»"}
ORDER_LONE = "”»"
ORDER_UNSEEN = ("Cc", "Cf", "Co", "Cn")      # the categories of a character that a new line may not hold, but tab
ORDER_LINE_MOST, ORDER_MAY_MOST = 400, 200   # characters of the new line of an order; in May do without asking
ORDER_IN_MOST, ORDER_OUT_MOST = 3, 1         # lines in and out of one profile across the orders at one message
ORDER_FROM = 200                # characters of the owner's message that a refusal gives to copy from
ORDER_MESSAGES_READ = 500       # the owner's newest messages to the manager in which the hub looks for one agent
ORDER_MISSED = "profile_order_missed"   # kv: the edit digests of the newest plans of rule A that the hub refused (2.6)
ORDER_MISSED_MOST = 50
TEAM_SAID_NO = "team_said_no"   # kv: the newest presses of No on a team card, [{edits, agents, at, need, title}] (4.2)
TEAM_SAID_NO_MOST = 50
ORDER_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
                "November", "December")
TEAM_ALREADY_WORDS = "Closed by the hub: this change is in the profile already."
ORDER_MESSAGES = ("SELECT u.*, e.read_at FROM ui_requests u JOIN events e ON e.id=u.event_id WHERE u.recipient=? AND "
                  "u.kind='message' AND u.need_id IS NULL AND NOT EXISTS (SELECT 1 FROM ui_requests c WHERE "
                  "c.replaces_request_id=u.request_id) ORDER BY u.event_id DESC LIMIT ?")


def order_names(text, agent, mentions=(), span=None):
    """True when these words, or their part span (start, end), name the agent: by its name or the owner's spelling of
    it as a whole name, in any case and also after "@", or by a tag of the owner's app (ui_requests.mentions). A role
    title does not."""
    start, end = span or (0, len(text))
    part = re.sub(r"(?<![\w.])@(?=\w)", " ", text[start:end]).casefold()
    return card_names(part, {agent.casefold(), agent_name(agent).casefold()}) or any(
        m.get("agent") == agent and isinstance(m.get("start"), int) and isinstance(m.get("length"), int) and
        m["start"] < end and start < m["start"] + m["length"] for m in mentions)


def order_quoted(text):
    """The spans (start, end) of a message that stand in quotation marks (ORDER_QUOTES). A ’ between two letters is an
    apostrophe ("he’s"), and it closes no span."""
    out, i = [], 0
    while i < len(text):
        c = text[i]
        if c in ORDER_QUOTES:
            j = next((k for k in range(i + 1, len(text)) if text[k] in ORDER_QUOTES[c] and
                      not (text[k] == "’" and text[k - 1:k].isalpha() and text[k + 1:k + 2].isalpha())), None)
            if j is None:
                return out + [(i, len(text))]
            out.append((i, j + 1))
            i = j + 1
        elif c in ORDER_LONE:
            return out + [(i, len(text))]
        else:
            i += 1
    return out


def order_sentences(text):
    """The sentences of the owner's message, split as CARD_SENTENCE splits them: [(start, end, words, counts)]. A
    sentence does not count when a part of it stands in a quoted span, or when its line starts with ">"."""
    spans, at = [], 0
    for m in CARD_SENTENCE.finditer(text):
        spans.append((at, m.start()))
        at = m.end()
    spans.append((at, len(text)))
    quoted, out = order_quoted(text), []
    for start, end in spans:
        if not text[start:end].strip():
            continue
        line = text[text.rfind("\n", 0, start) + 1:].split("\n", 1)[0]
        inside = any(qs < end and start < qe for qs, qe in quoted)
        out.append((start, end, text[start:end].strip(), not inside and not line.lstrip().startswith(">")))
    return out


def order_frame(at):
    """The hub's frame of a new line of rule A, ('The owner, <day> <month> <year>: "', '"'), with the day of the
    owner's message (the time at) in the fleet's zone (goal_settings)."""
    day = datetime.datetime.fromtimestamp(at, goal_settings()[2])
    return f'The owner, {day.day} {ORDER_MONTHS[day.month - 1]} {day.year}: "', '"'


def order_named(row, agent):
    """(the sentences of the owner's message row, the first and the last of them that name the agent), or None when
    none does, or when one that does stands in a quote or after ">": such a message gives no order for the agent."""
    text = row["text"] or ""
    sentences, mentions = order_sentences(text), mentions_read(row["mentions"])
    named = [k for k, (start, end, _, _) in enumerate(sentences) if order_names(text, agent, mentions, (start, end))]
    if not named or not all(sentences[k][3] for k in named):
        return None
    return sentences, named[0], named[-1]


def order_line_ok(words, row, agent):
    """True when the words of a new line are the hub's frame of the owner's message row and between its marks
    sentences of the message that follow each other, joined by one space, as plain_words compares them, and nothing
    else: at least CARD_WORDS_MIN characters, each sentence counts (order_sentences), and the run holds each sentence
    that names the agent, so "But not Leo." is never left out (the design's 2.3)."""
    opened, closed = order_frame(row["created"])
    found = order_named(row, agent)
    if found is None or len(words) < len(opened) + len(closed) or not words.startswith(opened) or \
            not words.endswith(closed):
        return False
    given = words[len(opened):len(words) - len(closed)]
    run = plain_words(given)
    if len(given.strip()) < CARD_WORDS_MIN:
        return False
    sentences, first, last = found
    plains = [plain_words(x[2]) for x in sentences]
    for i in range(first, -1, -1):
        if not sentences[i][3]:
            break
        size = -1
        for j in range(i, len(sentences)):
            if not sentences[j][3]:
                break
            size += len(plains[j]) + 1
            if size > len(run):
                break
            if j >= last and size == len(run) and " ".join(plains[i:j + 1]) == run:
                return True
    return False


def order_guard(line):
    """The first guard word of a line (ORDER_GUARDS, or a word that ends with n't), as whole words of its order_key in
    one case, or None."""
    for word in ORDER_WORD.findall(unicodedata.normalize("NFC", " ".join(order_key([line])))):
        if word in ORDER_GUARDS or word.endswith("n't"):
            return word
    return None


def order_unseen(line):
    """True when a new line holds a character that a reader does not see, or a line end of another kind."""
    return any(c != "\t" and unicodedata.category(c) in ORDER_UNSEEN or c in (chr(0x2028), chr(0x2029)) for c in line)


def order_ended(line):
    """The new line as the place check reads it (D16): the frame's closing mark ends a sentence, so a sentence of the
    owner's with no end mark ("come on") does not make it a line that opens others; one that ends with ":" still
    does."""
    if line.endswith('"') and line[:-1].rstrip(ORDER_CLOSES)[-1:] not in tuple(".!?。！？:："):
        return line[:-1] + '."'
    return line


def order_edit_key(line):
    """A line's words in an edit digest: order_key, with the Cf characters and the marks *, _ and ` out."""
    return order_key(["".join(c for c in line if c not in "*_`" and unicodedata.category(c) != "Cf")])[0]


def team_plan_edits(profiles):
    """(the edits, their digest) of a plan's profile changes (the design's 4.1): for each line that changes, [agent,
    the section's key, in or out, its words as order_key gives them with the Cf characters and the marks *, _ and `
    out], sorted. A free section gives the key other with no title, so a move to another free section is the same
    edit. No empty line, no line that stays and no base is in it, so the same edits on another base give the same
    digest."""
    edits = []
    for p in profiles:
        old, new = p["sections"], parse_profile(p["new"].decode("utf-8", "replace"))
        pairs = [(s, next((x for x in old if section_same(x, s)), None)) for s in new] + \
            [(None, x) for x in old if not any(section_same(x, s) for s in new)]
        for now_, was in pairs:
            a, b = ([x for x in (s["text"] if s else "").split("\n") if x.strip()] for s in (was, now_))
            for op, i1, i2, j1, j2 in team_diff_ops(a, b):
                if op != "equal":
                    edits += [[p["agent"], (was or now_)["key"], "out", order_edit_key(x)] for x in a[i1:i2]]
                    edits += [[p["agent"], (was or now_)["key"], "in", order_edit_key(x)] for x in b[j1:j2]]
    edits.sort()
    return edits, hashlib.sha256(json.dumps(edits, ensure_ascii=False).encode()).hexdigest()


def profile_order_section(giver, p):
    """The one section that a profile change of rule A changes, (key, title, text before, text after), or None for a
    change of another shape, which is a card at once (the design's 2.2): another section changes too, a section is new,
    removed or renamed, it is a section of the owner's decisions but May do without asking, two free sections have one
    title, it is the manager's own profile (C7), or the words before the first section are not the hub's."""
    n, old = p["agent"], p["sections"]
    new = parse_profile(p["new"].decode("utf-8", "replace"))
    if n == giver or [(s["key"], s["title"]) for s in old] != [(s["key"], s["title"]) for s in new] or \
            not profile_order_head(n, p["text"]):
        return None
    free = [order_title(s["title"]) for s in old if s["key"] == "other"]
    if len(free) != len(set(free)) or any(s["key"] == "other" and profile_key(s["title"]) != "other" for s in old):
        return None
    changed = [(o, s) for o, s in zip(old, new) if o["text"] != s["text"]]
    if len(changed) != 1 or changed[0][0]["key"] not in ("other", "may_do"):
        return None
    return changed[0][0]["key"], changed[0][0]["title"], changed[0][0]["text"], changed[0][1]["text"]


def need_about_agent(n, agent):
    """True when the card n is about the agent: it changes the agent's profile, names the agent in its title or why,
    or carries a question of the agent's task."""
    return any(c.get("kind") == "profile" and c.get("agent") == agent for c in (team_card(n) or {}).get("changes") or
               []) or order_names(f"{n['title'] or ''}\n{n['why'] or ''}", agent) or bool(n["question"] and read_row(
                   "SELECT 1 FROM questions q JOIN tasks t ON t.id=q.task WHERE q.id=? AND t.owner=?",
                   (n["question"], agent)))


def profile_order_reset(agent, at, changed, rev):
    """True when a later word of the owner's came after the message of the time at about the agent (the design's 2.1),
    of any hand: an answer of the owner's, or the owner's words under a card before an answer (need_talk), on a card
    about the agent (need_about_agent); a guard word in a message to the agent's own chat or in a steer of its task;
    or a write of the agent's profile that is no order, in a section that the plan changes (changed: [(key, title)]).
    A write of another section is no reset."""
    if any(need_about_agent(n, agent) for n in read_rows(
            "SELECT * FROM needs WHERE answered>? AND answered_by IS NULL AND answer IS NOT NULL", (at,))) or \
            any(need_about_agent(n, agent) for n in read_rows(
                "SELECT * FROM needs WHERE id IN (SELECT need FROM need_talk WHERE who='owner' AND ts>?)", (at,))):
        return True
    if any(order_guard(r["text"] or "") for r in read_rows(
            "SELECT text FROM ui_requests WHERE recipient=? AND kind='message' AND created>? UNION ALL SELECT s.text "
            "FROM steers s JOIN tasks t ON t.id=s.task WHERE t.owner=? AND s.created>?", (agent, at, agent, at))):
        return True
    path = f"profiles/{agent}.md"
    code, out, _ = git_kit("log", "-n", "200", "--format=%H %ct %P", rev, "--", path)
    if code != 0:
        raise team_unread()
    orders = {r["commit_after"] for r in read_rows("SELECT commit_after FROM profile_orders WHERE agent=?", (agent,))}
    for line in out.splitlines():
        commit, when, *parents = line.split()
        if int(when) <= at or commit in orders:     # git's dates are whole seconds, and a clock can go back
            continue
        texts = [git_blob(rev_, path) if rev_ else None for rev_ in (parents[0] if parents else None, commit)]
        was, now_ = (parse_profile(t.decode("utf-8", "replace")) if t else [] for t in texts)
        for key, title in changed:
            probe = {"key": key, "title": title}
            texts = [next((s["text"] for s in group if section_same(s, probe)), None) for group in (was, now_)]
            if texts[0] != texts[1]:
                return True
    return False


def profile_order_message(giver, agent, changed, rev):
    """The owner's message M of rule A for this agent (the design's 2.1), or None: the newest message of the owner's
    to the manager that names the agent, among all of them, read or not, stopped or not, of any hand (a correction
    stands in the place of the message that it replaced); and only when that one is typed in a Founderizer app (hand
    app or device, no connected app, no chat app), the manager read it, no press of Stop names it, and no later word of
    the owner's came after it (profile_order_reset). So an older message never steps over a newer one."""
    m = next((r for r in read_rows(ORDER_MESSAGES, (giver, ORDER_MESSAGES_READ))
              if order_names(r["text"] or "", agent, mentions_read(r["mentions"]))), None)
    if m is None or m["hand"] not in PROFILE_ORDER_HANDS or m["connection"] is not None or m["origin"] or \
            m["read_at"] is None or read_row("SELECT 1 FROM chat_stops WHERE request=? LIMIT 1", (m["request_id"],)):
        return None
    return None if profile_order_reset(agent, m["created"], changed, rev) else m


def order_named_since(giver, agent, at):
    """True when a message of the owner's to the manager after the time at, of any hand, which the manager read, names
    the agent (rule C, the design's 4.3, as ask_message reads a message). An order still needs a typed M (rule A)."""
    return any(order_names(r["text"] or "", agent, mentions_read(r["mentions"])) for r in read_rows(
        "SELECT u.text, u.mentions FROM ui_requests u JOIN events e ON e.id=u.event_id WHERE u.recipient=? AND "
        "u.kind='message' AND u.need_id IS NULL AND u.created>? AND e.read_at IS NOT NULL", (giver, at)))


def order_hunk(was, now_, ins, outs, ops, title, insert_only):
    """(the first rule of the design's 2.2 and 2.4 that the one hunk of an order breaks, as (check, words), or None;
    the line that stands just before the new line). The new line is a piece of its own and the line out a whole piece
    of one line at the same place (order_pieces), in a section where no line opens others, and the rest of the section
    stays as it was, in form and words. May do without asking takes a new line only."""
    if len(ins) > 1 or len(outs) > 1:
        return ("size", f"an order gives one new line and takes out at most one line, and this plan gives {len(ins)} "
                        f"and takes out {len(outs)} in {title}"), None
    line = ins[0]
    if len(line) > (ORDER_MAY_MOST if insert_only else ORDER_LINE_MOST):
        return ("size", f"the new line of {title} has {len(line)} characters, and an order gives at most "
                        f"{ORDER_MAY_MOST if insert_only else ORDER_LINE_MOST} there"), None
    if insert_only and outs:
        return ("place", f"{title} takes a new line only, with no line out"), None
    if len(ops) > 1:
        return ("place", f"the line out of {title} does not stand at the place of the new line"), None
    ended = order_ended(line)
    checked = "\n".join(ended if x.rstrip() == line else x for x in str(now_).replace("\r\n", "\n").split("\n"))
    (before, opener), (after, opened) = order_pieces(was), order_pieces(checked)
    if opener or opened:
        return ("place", f"the line \"{clip((opener or opened).strip(), PROFILE_ORDER_SAID)}\" can open other lines "
                         f"of {title}, so no line comes in or leaves there by an order"), None
    kin = next((k for k, piece in enumerate(after) if piece[0] == [ended] and piece[1] is not None), None)
    if kin is None:
        return ("place", f"the new line of {title} is no piece of its own: an item of the flat list that is the whole "
                         f"section, with its mark, or a paragraph of its own between empty lines, with no list right "
                         f"before or after it"), None
    kouts = [None] if not outs else [k for k, piece in enumerate(before) if piece[0] == outs and piece[1] is not None]
    if not kouts:
        return ("place", f"the line out \"{clip(outs[0].strip(), PROFILE_ORDER_SAID)}\" is no whole piece of {title}: "
                         f"an item of its list, or a whole paragraph of one line"), None
    if not any(order_text(before, set() if k is None else {k}) == order_text(after, {kin}) for k in kouts):
        return ("place", f"the lines of {title} that stay change their form or their place"), None
    return None, after[kin - 1][0][-1] if kin else None


def profile_order_recorded(agent, title, line, prior, since):
    """True when this new line is word for word (order_key) a line that an earlier order took out of that section of
    the agent, at its place just after the line that stood before it, and the owner's message of the time since came
    after that order (the design's 2.3, a line of the record): so a line goes back also after the owner's save."""
    key, before = order_key([line]), None if prior is None else order_key([prior])
    for r in read_rows("SELECT lines FROM profile_orders WHERE agent=? AND at<?", (agent, since)):
        for x in json.loads(r["lines"]):       # a take-back's line out is an order's own line, not the owner's
            if x["way"] == "out" and "undoes" not in x and order_title(x["section"]) == order_title(title) and \
                    order_key(x["line"].split("\n")) == key and \
                    (None if x.get("after") is None else order_key([x["after"]])) == before:
                return True
    return False


def profile_order_undo(agent, title, ins, outs, was, now_):
    """The order of rule A whose take-back this hunk is (the design's 2.8), {id, message, came, left}, or None: before
    the owner's own save of the profile, once, its new line leaves, and the line that left with it comes back at that
    place, each the record's own line, and the rest of the section (was, now_) keeps its form. A take-back needs no
    message of the owner's and no quote, because its lines are the record's."""
    rows = read_rows("SELECT id, lines, message, owner_saved FROM profile_orders WHERE agent=? AND message IS NOT NULL "
                     "ORDER BY id DESC", (agent,))
    lines = {r["id"]: json.loads(r["lines"]) for r in rows}
    undone = {x.get("undoes") for r in rows for x in lines[r["id"]]}
    for r in rows:
        if r["owner_saved"] is not None or r["id"] in undone or any("undoes" in x for x in lines[r["id"]]):
            continue
        came = next((x for x in lines[r["id"]] if x["way"] == "in"), None)
        left = next((x for x in lines[r["id"]] if x["way"] == "out"), None)
        if came and order_title(came["section"]) == order_title(title) and outs == [came["line"]] and \
                ins == ([left["line"]] if left else []) and order_undone(was, came["line"], left) == \
                order_text(order_pieces(now_)[0]):
            return {"id": r["id"], "message": r["message"], "came": came, "left": left}
    return None


def order_undone(was, came, left):
    """The text of a section (order_text) after the take-back of an order: its new line `came` out, and the line that
    left with it (left, a record line, or None) back at that place."""
    lines = str(was).replace("\r\n", "\n").split("\n")
    at = next(i for i, x in enumerate(lines) if x.rstrip() == came)
    return order_text(order_pieces("\n".join(lines[:at] + ([left["line"]] if left else []) + lines[at + 1:]))[0])


def profile_order_move(p, message, lines):
    """One profile's move of an order of rule A, as profile_order_make keeps it."""
    m = read_row("SELECT event_id FROM ui_requests WHERE request_id=?", (message,))
    return {"agent": p["agent"], "role": p["role"], "size_before": len(p["text"]),
            "size_after": len(p["new"].decode("utf-8")),
            "lines": lines, "base": hashlib.sha256(p["text"].encode()).hexdigest(), "file": p["new"],
            "message": message, "event": m["event_id"] if m else None}


def profile_order_words(giver, effect, back_only=False):
    """Rule A (the design's 2): ("order", moves) for a plan whose one hunk in each profile is the hub's frame and whole
    sentences of the owner's message M about that agent (profile_order_message), within its checks of the line, its
    size, its place and its guard; ("refuse", the manager's words) for a plan that misses one of those, once, with no
    card and no notice (the same edits again are a card); ("card", None) for each other plan, and at once for a miss
    of the sections or of M. A take-back of an order (profile_order_undo) is an order too; back_only: only that."""
    moves, miss = [], None
    for p in effect["profiles"]:
        n = p["agent"]
        shape = profile_order_section(giver, p)
        if shape is None:
            return "card", None
        key, title, was, now_ = shape
        a, b = ([x.rstrip() for x in str(t).replace("\r\n", "\n").split("\n") if x.strip()] for t in (was, now_))
        ops = [o for o in team_diff_ops(a, b) if o[0] != "equal"]
        ins, outs = [x for o in ops for x in b[o[3]:o[4]]], [x for o in ops for x in a[o[1]:o[2]]]
        undo = profile_order_undo(n, title, ins, outs, was, now_) if len(ops) == 1 and len(outs) == 1 else None
        if undo:
            back = ([{"section": title, "line": undo["left"]["line"], "way": "in", "after": undo["came"]["after"],
                      "undoes": undo["id"]}] if undo["left"] else []) + \
                [{"section": title, "line": undo["came"]["line"], "way": "out", "after": undo["came"]["after"],
                  "place": None, "ref": None, "undoes": undo["id"]}]
            moves.append(profile_order_move(p, undo["message"], back))
            continue
        if back_only or not ins or any(map(order_unseen, ins)):
            return "card", None
        m = profile_order_message(giver, n, [(key, title)], effect["rev"])
        if m is None or order_named(m, n) is None:      # M names the agent in a quote, or after ">": no order
            return "card", None
        found, prior = order_hunk(was, now_, ins, outs, ops, title, key == "may_do")
        if found is None and not profile_order_recorded(n, title, ins[0], prior, m["created"]) and \
                not order_line_ok((order_item(ins[0]) or ("", ins[0]))[1], m, n):
            found = ("line", f"the new line of {title} is not the hub's frame with whole sentences of the owner's "
                             f"message that follow each other and hold each one that names {p['role']}")
        if found is None and outs and order_guard(outs[0]):
            found = ("guard", order_guard(outs[0]), outs[0])
        if found is None:
            done = [x for r in read_rows("SELECT lines FROM profile_orders WHERE agent=? AND message=?",
                                         (n, m["request_id"])) for x in json.loads(r["lines"])]
            came, left = sum(x["way"] == "in" for x in done) + 1, sum(x["way"] == "out" for x in done) + len(outs)
            if came > ORDER_IN_MOST or left > ORDER_OUT_MOST:
                found = ("cap", f"the orders at the owner's message M-{m['event_id']} would give this profile "
                                 f"{came} new lines and {left} lines out, and they give at most {ORDER_IN_MOST} and "
                                 f"{ORDER_OUT_MOST}")
        if found:
            miss = miss or (found, m, p)
            continue
        moves.append(profile_order_move(p, m["request_id"], [{"section": title, "line": ins[0], "way": "in",
                                                              "after": prior}] +
                                        [{"section": title, "line": x, "way": "out", "after": prior, "place": None,
                                          "ref": None} for x in outs]))
    if miss:
        digest = team_plan_edits(effect["profiles"])[1]
        kept = json.loads(kv_get(ORDER_MISSED) or "[]")
        if digest in kept:
            return "card", None         # the same edits again: the owner's press decides them
        kv_set(ORDER_MISSED, json.dumps((kept + [digest])[-ORDER_MISSED_MOST:]))
        return "refuse", order_refusal(*miss)
    return ("order", moves) if moves else ("card", None)


def order_refusal(found, m, p):
    """The manager's words of a plan of rule A that the hub refused once (the design's 5)."""
    if found[0] == "guard":     # the code readers' B-M1: never a profile that says two opposite things
        return (f"Not made, and no card yet: the line \"{clip(found[2].strip(), PROFILE_ORDER_SAID)}\" holds the "
                f"guard word \"{found[1]}\", and a guard leaves a profile only at the owner's press. If your new line "
                f"says the opposite of it, give this same plan again: it is then a card. Else give it with no line "
                f"out.")
    if found[0] == "cap":       # no line of that message passes now
        return f"Not made, and no card: {found[1]}. Give it again: then it is a card."
    opened, _ = order_frame(m["created"])
    return (f"Not made, and no card: {found[1]}. The owner's message M-{m['event_id']} "
            f"({opened[len('The owner, '):-3]}) starts: \"{(m['text'] or '')[:ORDER_FROM]}\". Write the new line, "
            f"after the section's list mark if it is a list, as `{opened}<the sentences of it that name "
            f"{p['role']}, and the ones between>\"`, and nothing else. The same change again is a card.")


def team_plan_said_no(giver, changes, effect):
    """Rule C (the design's 4): the manager's words when the owner said No to this change and no message of the
    owner's to the manager names its agent after that No; else None. A No is a press of the No option of a team card
    with the same edits (team_plan_edits), or the owner's own save that took out a line that an order of rule A put
    in, when the profile does not hold that line now: then a plan that puts it in again, in the same agent's section
    key, is refused, also beside other lines. Words on a card are no No here."""
    if not changes or not all(c["kind"] == "profile" for c in changes):
        return None
    edits, digest = team_plan_edits(effect["profiles"])
    for no in reversed(json.loads(kv_get(TEAM_SAID_NO) or "[]")):
        if no.get("edits") == digest and not all(order_named_since(giver, n, no["at"]) for n in no["agents"]):
            names = " and ".join(shown_role(n) for n in no["agents"])
            return (f"Not raised: the owner pressed No on N-{no['need']} ({no['title']}). Give this change again only "
                    f"when a newer message of the owner's names {names}. Do not ask the owner for it again, in a card "
                    f"or in a message.")
    for p in effect["profiles"]:
        n, held = p["agent"], {order_key([x]) for s in p["sections"] for x in s["text"].split("\n") if x.strip()}
        rows = read_rows("SELECT * FROM profile_orders WHERE agent=? AND message IS NOT NULL ORDER BY id", (n,))
        lines = [(r, x) for r in rows for x in json.loads(r["lines"])]
        undone = {x.get("undoes") for _, x in lines}
        for r, x in lines:
            if r["owner_saved"] is None or x["way"] != "in" or "undoes" in x or r["id"] in undone or \
                    order_key([x["line"]]) in held or \
                    any(y["way"] == "out" and q["id"] > r["id"] and order_key([y["line"]]) == order_key([x["line"]])
                        for q, y in lines):
                continue
            taken = [n, profile_key(x["section"]), "in", order_edit_key(x["line"])]
            if taken in edits and not order_named_since(giver, n, r["owner_saved"]):
                return (f"Not raised: the owner's own save of the profile of {p['role']} took the line "
                        f"\"{clip(x['line'].strip(), PROFILE_ORDER_SAID)}\" out after an order put it in. Give this "
                        f"change again only when a newer message of the owner's names {p['role']}. Do not ask the "
                        f"owner for it again, in a card or in a message.")
    return None


def team_said_no_rows(need, t0):
    """Inside the owner's answer (phone_submit), with DB.execute only: the owner's press of the No option of a team
    card of profile changes, kept with its edit digest and its agents for rule C, the newest TEAM_SAID_NO_MOST."""
    in_transaction("team_said_no_rows")
    plan = team_card(need)
    if not plan or not plan.get("edits"):
        return
    row = DB.execute("SELECT v FROM kv WHERE k=?", (TEAM_SAID_NO,)).fetchone()
    kept = json.loads(row["v"]) if row else []
    kept.append({"edits": plan["edits"], "agents": sorted({c["agent"] for c in plan["changes"]}), "at": t0,
                 "need": need["id"], "title": need["title"]})
    DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
               (TEAM_SAID_NO, json.dumps(kept[-TEAM_SAID_NO_MOST:], ensure_ascii=False)))


PROFILE_ORDER_MAKING = "profile_order_making"   # kv: the order that the hub makes now, from before its commit to its
                                                # record, as JSON (profile_order_make, profile_order_land)
PROFILE_ORDERS_READ = {"start": False}          # in this process: profile_orders_repair read every agent's orders


def profile_order_make(giver, changes, command, owner_asked=False, ask_why=None):
    """Under KIT and LOCK (kit_lock, KIT_TOOLS): the plan as an order, at once, and the manager's answer; None for a
    plan that is a card (profile_order); a ToolError for a plan that only takes lines out and misses, with no card. An
    order is one commit of the profile files, "Fleet manager put the profile of <agent> in order", on the revision whose
    profiles and places the plan read (check). A mark before the commit (PROFILE_ORDER_MAKING) holds the record, so that
    a stop of the hub after the commit leaves it to the next pass (profile_order_land). No row in needs, no notice and
    no line in the owner's chat. ask_why: why the `ask` that the plan gave opens no card (profile_order_ask)."""
    team_plan_busy()
    effect = team_plan_effect(changes, shown=False)
    if not all([profile_orders_ended(p["agent"]) for p in effect["profiles"]]):
        raise team_unread()             # a put-back could pass an owner's save that git did not show
    kind, moves = profile_order(giver, effect, owner_asked, ask_why)
    if kind == "card":
        return None
    if kind == "refuse":
        raise ToolError(moves)
    said_no = team_plan_said_no(giver, changes, effect) if any(m.get("message") for m in moves) else None
    if said_no:             # rule C, also where git's whole seconds hide a save of the owner's right after M
        raise ToolError(said_no)
    files = {f"profiles/{m['agent']}.md": m["file"] for m in moves}
    bases = {f"profiles/{m['agent']}.md": m["base"] for m in moves}

    def same_base(at):
        if at != effect["rev"]:         # the places and the profiles were read at effect["rev"] (round 2's open path)
            raise ToolError("The fleet's configuration changed while the hub checked this order, so nothing changed: "
                            "give the plan again.")
        for path, sha in bases.items():
            data = git_blob(at, path)
            if data is None or hashlib.sha256(data).hexdigest() != sha:
                raise ToolError(f"{path} changed after you read it: read it again, and give the plan again.")
    names = [m["agent"] for m in moves]
    first = next(iter(files))
    some = "s" if len(names) > 1 else ""
    # rule A: the mark carries the owner's message of each profile, so that a landed order keeps it
    mark = {"giver": giver, "rev": effect["rev"], "command": command, "at": now(),
            "subject": f"Fleet manager changed the profile{some} of {key_names(names)} at the owner's message"
            if any(m.get("message") for m in moves) else f"Fleet manager put the profile{some} of "
                                                           f"{key_names(names)} in order",
            "moves": [{k: m[k] for k in ("agent", "role", "size_before", "size_after", "lines", "message", "event")
                       if k in m} for m in moves]}
    if kv_get(PROFILE_ORDER_MAKING):    # an older order whose record still waits (profile_order_land): it keeps it
        raise TeamPassing(PROFILE_ORDER_WAITS, "an earlier order still waits for its record")
    kv_set(PROFILE_ORDER_MAKING, json.dumps(mark, ensure_ascii=False))
    try:            # a busy turn, a fetch or a push that failed, local changes: no fault of the hub's, and no write
        commit = commit_kit_file(first, files[first], mark["subject"],
                                 more={p: d for p, d in files.items() if p != first} or None, check=same_base)
    except Refusal as e:
        said = str(e).strip().rstrip(".")
        raise ToolError(f"The hub did not make this order, and nothing changed. {said[:1].upper()}{said[1:]}. Give the "
                        f"plan again.") from None
    return profile_order_record(dict(mark, at=now()), commit)


def profile_order_record(mark, commit, landed=False):
    """The record of an order (PROFILE_ORDER_MAKING) whose commit is in the hub's checkout, and the manager's answer:
    what a pressed plan does after a profile (the time of the change, the new number of its free text with no ask, the
    update of each machine), and one row for each agent (profile_orders), the answer under the plan's request_id and
    the end of the mark in one transaction. landed: a stop of the hub cut the first try, so the manager reads the
    answer as a message too."""
    code, parent, _ = git_kit("rev-parse", f"{commit}^")
    parent = parent.strip() if code == 0 and parent.strip() else mark["rev"]
    said, moves = [], [m for m in mark["moves"] if m["agent"] in agents()]
    words = [m for m in moves if m.get("message")]      # rule A: an order at the owner's message
    for m in moves:
        n = m["agent"]
        # the head of the agent's notes compares the time (notes_start_text); a later save of the owner's keeps its own
        kv_set(PROFILE_CHANGED + n, max(mark["at"], float(kv_get(PROFILE_CHANGED + n) or 0)))
        data = git_blob(kit_revision(fresh=True), f"profiles/{n}.md")
        if data is not None:
            profile_long_after(n, parse_profile(data.decode("utf-8", "replace")), ask=False)
        out = [x for x in m["lines"] if x["way"] == "out"]
        back = len(m["lines"]) - len(out)
        where = collections.Counter(x["place"] for x in out)
        said.append(f"the profile of {m['role']} (profiles/{n}.md) goes from {m['size_before']:,} to "
                    f"{m['size_after']:,} characters" +
                    (f": {len(out)} line{'s' if len(out) != 1 else ''} left it, " +
                     ", ".join(f"{k} in {place}" for place, k in where.items()) if out else "") +
                    (f"{';' if out else ':'} {back} line{'s' if back != 1 else ''} came back into it" if back else ""))
    text = (f"Made at once, with no card, in commit {commit[:12]}: " + "; ".join(said) + ". The hub keeps a record of "
            "each line, the line before it and its place for the owner, and a plan that gives a section with such a "
            "line again, just after the line that stood before it, puts it back with no card. After the agent's next "
            "20 tasks that start after this order and finish, the hub sends you its results before and after. Each "
            "agent whose profile changed reads it at its next session's start.") if not words else \
        profile_order_said(words, commit)
    t0 = now()
    with transaction():
        DB.execute("DELETE FROM kv WHERE k=?", (PROFILE_ORDER_MAKING,))
        for m in moves:
            DB.execute("UPDATE profile_orders SET measured=-1 WHERE agent=? AND measured IS NULL", (m["agent"],))
            DB.execute("INSERT INTO profile_orders(agent,at,commit_before,commit_after,size_before,size_after,lines,"
                       "measured,message) VALUES(?,?,?,?,?,?,?,?,?)",
                       (m["agent"], mark["at"], parent, commit, m["size_before"], m["size_after"],
                        json.dumps(m["lines"], ensure_ascii=False), -1 if m.get("message") else None, m.get("message")))
            if m.get("message"):
                profile_order_quiet_rows(mark["giver"], m, t0)
        if mark["command"] and not DB.execute("SELECT 1 FROM tool_commands WHERE agent=? AND request_id=?",
                                              tuple(mark["command"][:2])).fetchone():
            keep_command(mark["command"], {"text": text}, now())    # a request_id that another call took keeps that
        if landed:
            event_rows([(mark["giver"], "say", None, f"[hub] The hub stopped while it made your plan, and its order "
                         f"stands. {text}", None)], now())
        log_row(mark["giver"], f"put the profile of {key_names([m['agent'] for m in moves])} in order with no card, in "
                               f"{commit[:12]}")
    for name in agents():           # every machine, as at the owner's save: same_code counts a profile
        request_update(name, commit)
    return text


def profile_order_said(moves, commit):
    """The manager's answer of an order of rule A (the design's 2.7)."""
    events = list(dict.fromkeys(f"M-{m['event']}" for m in moves if m.get("event")))
    said = []
    for m in moves:
        came, left = (sum(x["way"] == way for x in m["lines"]) for way in ("in", "out"))
        section = m["lines"][0]["section"]
        said.append(f"in {section} of {m['role']}, " + " and ".join(
            ([f"{came} line came in"] if came else []) + ([f"{left} line left"] if left else [])) +
            (", which takes back the order at that message" if any("undoes" in x for x in m["lines"]) else ""))
    return (f"Made at once, with no card, at the owner's message{'s' if len(events) > 1 else ''} "
            f"{' and '.join(events)}, in commit {commit[:12]}: {'; '.join(said)}. The hub answered the owner's message "
            f"with what changed: add only what it does not say. When a line of Must ask first says the opposite, or "
            f"another line of that section is now unclear, give the plan with that line too: it is a card. After the "
            f"owner's own save of this profile, only a new plan changes it.")


def profile_order_quiet_rows(giver, m, t0):
    """Inside the transaction of an order's record (profile_order_record), with DB.execute only: the hub's quiet line
    under the owner's message of rule A in the manager's chat (the design's 2.8), one for each order, as a report of
    the manager's with tell_owner's rules: linked to that message while it has no reply, else to none. It sends no
    notification, and a stop writes it once, with the record."""
    in_transaction("profile_order_quiet_rows")
    came, left = (next((mask_secrets((order_item(x["line"]) or ("", x["line"]))[1]) for x in m["lines"]
                        if x["way"] == way), None) for way in ("in", "out"))
    name = shown_role(m["agent"])
    if any("undoes" in x for x in m["lines"]):      # a take-back: the profile is as before that order
        text = f"The change of {name}'s profile at this message is undone." + \
            (f" This line is back: \"{came}\"." if came else "")
    else:
        text = f"{name}'s profile changed at this message." + (f" This line came in: \"{came}\"." if came else "") + \
            (f" This line left: \"{left}\"." if left else "") + \
            (" Say so here if you want the old line back." if left else " Say so here if you do not want it.")
    linked = DB.execute("SELECT 1 FROM owner_reports WHERE in_reply_to=?", (m["message"],)).fetchone()
    DB.execute("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) VALUES(?,?,?,?,?)",
               (text, f"M-{m['event']}", t0, giver, None if linked else m["message"]))


def profile_order_land():
    """Under LOCK or in a turn of the hub's writes, where no order runs (profile_order_make holds both from its mark to
    its record): the order whose record a stop of the hub cut off (PROFILE_ORDER_MAKING). Its commit in the hub's
    checkout, by its subject after the order's revision, gets its record; with no such commit nothing was made, and the
    mark goes, and so it does when a commit that the hub took back (undo_kit_push, 'Revert "<subject>"') follows it. A
    git that does not answer, and a push that the hub still has to take back (KIT_PUSHED), leave it to the next
    pass."""
    kept = kv_get(PROFILE_ORDER_MAKING)
    rev = kit_revision(fresh=True) if kept else None
    if not rev or kv_get(KIT_PUSHED):
        return
    try:
        mark = json.loads(kept)
        moves, rev0, subject = [m["agent"] for m in mark["moves"]], mark["rev"], mark["subject"]
    except (ValueError, TypeError, KeyError):       # a mark that cannot be read names no order: nothing to record
        kv_set(PROFILE_ORDER_MAKING, None)
        return
    # git's own records (log -z: a NUL between two commits, which no subject holds), and only the hub's own commits: a
    # subject with a line break of its own forged "<id> <subject>", and the order was recorded as landed on another
    # writer's commit (Door's readers of round 8)
    code, out, _ = git_kit("log", "-z", "--encoding=none", "--reverse", "--format=%H%x1f%ae%x1f%s", f"{rev0}..{rev}",
                           "--", *(f"profiles/{n}.md" for n in moves), errors="surrogateescape")
    if code != 0:
        return
    own, records = kit_own_commits(), lifecycle.log_records(out)
    if records is None or own.unread:   # the floor's commits unread: the next pass (my reader, rounds 13-14)
        return
    said = [(commit, words) for commit, _, words, _ in records if commit in own]
    at = next((i for i, (_, words) in enumerate(said) if words == subject), None)
    commit = None if at is None or any(words == f'Revert "{subject}"' for _, words in said[at + 1:]) else said[at][0]
    if commit:
        profile_order_record(mark, commit, landed=True)
    else:
        kv_set(PROFILE_ORDER_MAKING, None)


def profile_orders_repair(t0):
    """In tick, under LOCK: what a stop of the hub left open of an order (profile_order_land), and, once at each start,
    of the end of each order's way back (profile_orders_ended)."""
    profile_order_land()
    if not PROFILE_ORDERS_READ["start"]:
        PROFILE_ORDERS_READ["start"] = all([profile_orders_ended(r["agent"]) for r in read_rows(
            "SELECT DISTINCT agent FROM profile_orders WHERE owner_saved IS NULL")])     # else again at the next pass


PROFILE_ORDERS_MOST = 200       # orders that one read of the owner's gives, the newest


def profile_orders_view(agent=None):
    """The orders of one agent, or of every agent, newest first, for the owner's read (GET /ui/profile-orders): each
    with its time, its commits before and after, the profile's size before and after, its lines (a whole paragraph is
    one), when the hub measured the agent's results after it, and when a write of the profile that is no order came
    since (owner_saved), which ends the way back of its lines. Each line that left says whether its place still holds
    it now (still; null while git does not answer). Each line's words, and the line before it, are masked as they are
    read, as a lesson's are."""
    rows = read_rows("SELECT * FROM profile_orders" + (" WHERE agent=?" if agent else "") + " ORDER BY id DESC LIMIT ?",
                     ((agent,) if agent else ()) + (PROFILE_ORDERS_MOST,))
    rev, cache = kit_revision(fresh=True), {}

    def lines_view(r):
        lines = json.loads(r["lines"])
        # rule A: a line that left has no place, so nothing still holds it (null)
        still = iter(profile_order_still(r["agent"], [x for x in lines if x["way"] == "out"], rev, cache)
                     if r["message"] is None else [])
        for x in lines:
            x.pop("ref", None)
            x.pop("undoes", None)
            x.update(line=mask_secrets(x["line"]), after=None if x.get("after") is None else mask_secrets(x["after"]),
                     **({"still": next(still, None)} if x["way"] == "out" else {}))
        return lines
    return [{"id": r["id"], "agent": r["agent"], "at": r["at"], "commit_before": r["commit_before"],
             "commit_after": r["commit_after"], "size_before": r["size_before"], "size_after": r["size_after"],
             "measured": r["measured"] if (r["measured"] or 0) > 0 else None, "owner_saved": r["owner_saved"],
             "message": r["message"], "lines": lines_view(r)} for r in rows]


# F15 piece 3 (the owner, 22 November 2026: "a seamless experience that actually GETS better"): when the agent of an
# order has finished PROFILE_ORDER_MEASURE tasks after it, the hub sends the manager, once, the numbers of those tasks
# and of the as many before it, and no verdict; the owner gets nothing. A count of events, never of time (AUTONOMY.md
# decision 39). The number 20 is the analysis's own: no record gives a better one.
PROFILE_ORDER_MEASURE = 20
PROFILE_ORDER_COUNTED = {}      # an order's id -> when this process last counted its agent's finished tasks


def profile_order_tasks(agent, at, after):
    """The finished tasks of `agent` (a result delivered, the reviews left out) that started after the time `at`, the
    first to finish first, or that finished before it, the newest first: PROFILE_ORDER_MEASURE of them at the most. A
    task that ran at the time of the order read the profile of before, so it is in neither. read_rows only."""
    return read_rows(f"SELECT * FROM tasks WHERE owner=? AND delivered IS NOT NULL AND "
                     f"{'created>=' if after else 'delivered<'}? AND title NOT IN (?,?) "
                     f"ORDER BY delivered {'ASC' if after else 'DESC'}, id LIMIT ?",
                     (agent, at, *REVIEW_TITLES, PROFILE_ORDER_MEASURE))


def profile_order_numbers(agent, tasks):
    """The five numbers of these tasks of `agent`: results that their requester refused; tasks that needed doing
    again (a later task follows it, or the key of its case came back); questions that the agent asked up in them; the
    owner's messages about one of them and the owner's new wishes for the agent while they ran; and tokens a task, or
    None before any report."""
    if not tasks:
        return [0, 0, 0, 0, None]
    ids, marks = [t["id"] for t in tasks], ",".join("?" * len(tasks))
    again = 0
    for t in tasks:
        case = read_row("SELECT responsibility, key FROM duty_cases WHERE id=?", (t["duty_case"],)) \
            if t["duty_case"] else None
        again += bool(read_row("SELECT 1 FROM tasks WHERE follows=? LIMIT 1", (t["id"],)) or
                      case and read_row("SELECT 1 FROM duty_cases WHERE responsibility=? AND key=? AND id>? AND "
                                        "repeated=1 LIMIT 1", (case["responsibility"], case["key"], t["duty_case"])))
    asked = read_row(f"SELECT COUNT(*) n FROM questions WHERE asker=? AND task IN ({marks})", (agent, *ids))["n"]
    since = min(t["created"] for t in tasks)
    until = max(t["delivered"] for t in tasks)
    about = sum(1 for r in read_rows("SELECT about FROM ui_requests WHERE about IS NOT NULL AND created>=?", (since,))
                if (message_about_read(r["about"]) or None) and
                message_about_task(message_about_read(r["about"])) in ids)
    wishes = read_row("SELECT COUNT(*) n FROM standing WHERE agent=? AND author_kind='owner' AND created>=? AND "
                      "created<=?", (agent, since, until))["n"]
    tokens = read_row(f"SELECT SUM(st.total) total FROM session_tokens st JOIN (SELECT DISTINCT t.owner, "
                      f"json_extract(te.data, '$.session_id') sid FROM tasks t JOIN thread_events te ON te.task=t.id "
                      f"AND te.type='session' WHERE t.id IN ({marks})) s ON st.agent=s.owner AND st.session_id=s.sid",
                      tuple(ids))["total"]
    return [sum(1 for t in tasks if t["accepted"] == 0), again, asked, about + wishes,
            None if tokens is None else round(tokens / len(tasks))]


def profile_orders_measure(t0):
    """In tick, under LOCK: each order whose agent has finished PROFILE_ORDER_MEASURE tasks after it gets its one
    message to the manager, with each number of those tasks against the tasks before the order, the lines that left
    the profile and their places, and how a line comes back. Marked measured in the same transaction, so it comes
    once. An order that a later order of the same agent took the place of is never measured (measured -1). The count
    reads the agent's task history, so each order is counted at most every MEMORY_COUNT_EVERY seconds, as the memory's
    count is (duty_reviews), and with a count of at most PROFILE_ORDER_MEASURE rows before any row is read: an
    agent that never finishes 20 tasks after its order is not read at each pass of the tick for ever."""
    mgr = manager_name()
    for r in read_rows("SELECT * FROM profile_orders WHERE measured IS NULL ORDER BY id"):
        if t0 - PROFILE_ORDER_COUNTED.get(r["id"], float("-inf")) < MEMORY_COUNT_EVERY:
            continue
        PROFILE_ORDER_COUNTED[r["id"]] = t0
        done = read_row("SELECT COUNT(*) n FROM (SELECT 1 FROM tasks WHERE owner=? AND delivered IS NOT NULL AND "
                        "created>=? AND title NOT IN (?,?) LIMIT ?)",
                        (r["agent"], r["at"], *REVIEW_TITLES, PROFILE_ORDER_MEASURE))["n"]
        if done < PROFILE_ORDER_MEASURE:
            continue
        after = profile_order_tasks(r["agent"], r["at"], True)
        before = profile_order_tasks(r["agent"], r["at"], False)
        old, new = profile_order_numbers(r["agent"], before), profile_order_numbers(r["agent"], after)
        labels = ("results that their requester refused", "tasks that needed doing again",
                  "questions that it asked up", "the owner's messages about one of these tasks and new wishes of the "
                  "owner's for it", "tokens a task")
        pairs = "; ".join(f"{label}: " + ", ".join(f"{'no report' if v is None else f'{v:,}'} {when}"
                                                   for v, when in ((b, "before"), (a, "after")))
                          for label, b, a in zip(labels, old, new))
        out = [x for x in json.loads(r["lines"]) if x["way"] == "out"]
        if not profile_orders_ended(r["agent"]):
            continue                    # its last sentence waits until git answers
        ended = read_row("SELECT owner_saved FROM profile_orders WHERE id=?", (r["id"],))["owner_saved"] is not None
        left = "; ".join(f"\"{clip(x['line'].strip(), PROFILE_ORDER_SAID)}\" ({x['section']}, then put in {x['place']})"
                         for x in out)
        text = (f"[hub] {shown_role(r['agent'])} finished {len(after)} tasks that started after the order that put its "
                f"profile in "
                f"order (commit {r['commit_after'][:12]}). Its {len(before)} finished tasks before the order, and its "
                f"{len(after)} after it: {pairs}." + (f" What left the profile, each line and its place: {left}; "
                                                      f"git show {r['commit_after'][:12]} gives each line whole."
                                                      if out else "") +
                " If its results got worse, read what left the profile (the record names each line and its place), "
                "and put a line back with a plan that gives its section with that line again, just after the line "
                "that stood before it: " + ("a write of the profile since the order, a save or a press of the owner's, "
                                            "makes that plan a card." if ended else "it needs no card."))
        with transaction():
            DB.execute("UPDATE profile_orders SET measured=? WHERE id=? AND measured IS NULL", (t0, r["id"]))
            event_rows([(mgr, "say", None, text, None)], t0)


def team_plan_busy():
    """The refusal of a new plan while the hub still makes a plan that the owner pressed."""
    busy = read_row("SELECT k, v FROM kv WHERE k>=? AND k<? LIMIT 1", (TEAM_PLAN_MARK, TEAM_PLAN_MARK[:-1] + ";"))
    if busy:
        stuck = json.loads(busy["v"])
        raise ToolError(f"The hub still makes the plan that the owner pressed on "
                        f"N-{busy['k'][len(TEAM_PLAN_MARK):]}: wait for its message, then write the next plan." +
                        (f" It stands at its step {stuck.get('step')} after {stuck['tries']} failed passes, the "
                         f"last one: {stuck.get('last')}. Tell the owner in one line if it stays so."
                         if stuck.get("tries") else ""))


def owner_file_contents_ahead(changes):
    """The content of each owner-file change of a plan as team_owner_file builds it (knowledge_replaced, with no
    search), for the search before LOCK; a change that cannot be built now is left out, and its check under LOCK
    refuses it in its own words."""
    out, rev = [], kit_revision()
    for c in changes if isinstance(changes, list) else ():
        if isinstance(c, dict) and c.get("kind") == "owner_file" and isinstance(c.get("text"), str) and rev:
            try:
                before = git_blob(rev, c.get("path"))
                if before is not None:
                    out.append(knowledge_replaced(c["path"], before, c["text"], search=False).decode())
            except Exception:       # noqa: BLE001 -- a refusal comes under LOCK, in the check's own words
                pass
    return out


def team_plan_search_ahead(a):
    """call_tool, before the LOCK of change_team: the search for logins of the texts that its guard and its owner
    files' content search under LOCK (logins_search_ahead), so that those checks read the cache. A plan that its parse
    refuses is searched for nothing: the parse refuses it again under LOCK."""
    try:
        changes = team_plan_parse(a.get("changes"))
    except Exception:       # noqa: BLE001 -- the call under LOCK gives the refusal
        return
    title, why, words = (str(a.get(k) or "").strip() for k in ("title", "why", "words"))
    logins_search_ahead(title, why, words, json.dumps(changes, ensure_ascii=False),
                        *owner_file_contents_ahead(changes))


def t_change_team(agent, a):
    """change_team (the fleet manager): one plan of team changes, which only the owner's press of its card makes
    (owner API 1.214). Its checks run now, so that a plan that cannot work never reaches the owner; the card is the
    hub's own words from the kept plan, with the manager's title, why and words on it. An order (profile_order, F15)
    has no card: the hub makes it at once."""
    if agent != manager_name():
        raise ToolError("Only the fleet manager writes a plan of team changes: tell it what the team needs "
                        "(report_up).")
    refused = team_manager_refusal()
    if refused:
        raise ToolError(refused)
    title, why, words = (str(a.get(k) or "").strip() for k in ("title", "why", "words"))
    if not title or not why:
        raise ToolError("A plan needs a title, the decision that the owner makes, and a why: what the records show.")
    if len(words) > TEAM_PLAN_WORDS_CHARS:
        raise ToolError(f"words is at most {TEAM_PLAN_WORDS_CHARS} characters: the evidence, and what you did to "
                        f"keep what must stay.")
    bad = need_words(title, why, "", (), words, rest=NEED_WHY_REST_TEAM) or need_is_notice(title, why) or \
        need_asks_secret(title, why)
    if bad:
        raise ToolError(bad)
    if card_route(title, why, "", words, []):
        raise ToolError(CARD_ROUTE_REFUSAL)
    changes = team_plan_parse(a.get("changes"))
    plan = json.dumps(changes, ensure_ascii=False)        # the form that TEAM_PLAN_CHARS bounds
    try:                    # searched before LOCK (team_plan_search_ahead); a large text not in the cache is not here
        logins_or_passing(title, why, words, plan)
    except TeamPassing as e:
        raise ToolError(str(e)) from None
    guard(agent, title, why, words, plan)
    # F15: a plan that may be an order takes the owner's own newest message M-<n> as ask also when no work is filed
    # under it (the owner said "take that line out", and a card is the owner's way to decide it)
    order = all(c["kind"] == "profile" and c.get("agent") != agent for c in changes)
    own, why_not = profile_order_ask(agent, a.get("ask")) if order else (None, None)
    try:
        ask, ask_refused = (None if own and not own["asked"] else need_ask(agent, a.get("ask"))), None
    except ToolError as e:
        if not order:
            raise
        ask, ask_refused = None, e      # an order needs no ask: the refusal holds only if the plan is a card
    command, stored = agent_write(agent, "change_team", a, {"title": title, "why": why, "words": words,
                                                            "changes": changes, "ask": ask})
    if stored:
        return stored["text"]
    if order:                                                   # F15: perhaps an order
        with kit_lock():
            text = profile_order_make(agent, changes, command, bool(own), why_not)
        if text is not None:
            return text
        if ask_refused:
            raise ask_refused
    with LOCK:
        team_plan_busy()
        # owner API 1.404: an add of two or three names is a card with steps while the owner's apps draw them
        effect = team_plan_effect(changes, steps=apps_draw(NEED_STEPS))
        steps = effect["steps"]
        named = next((n for n in effect["names"] if re.search(rf"(?<![A-Za-z0-9-]){re.escape(n)}(?![A-Za-z0-9-])",
                                                              f"{title}\n{why}", re.I)), None) if steps else None
        if named:               # the title of the owner's card with steps names nobody, as his picture B draws it
            raise ToolError(f"{agent_name(named)} is one of the names: name nobody in the title or the why, because "
                            f"the owner chooses the name in the card")
        details = effect["details"] + (f"\n\n**{shown_role(agent)}'s words**\n\n{team_quote(words)}" if words else "")
        if len(details) > TEAM_PLAN_DETAILS_CHARS:
            raise ToolError("The card cannot show this plan with your words: shorten words, or split the plan.")
        shown = steps[0]["options"] if steps else effect["options"]
        options = check_need_options(shown, own=shown)          # the hub's own yes and No
        said_no = team_plan_said_no(agent, changes, effect)        # rule C: the owner's No holds
        if said_no:
            raise ToolError(said_no)
        kept = json.dumps(dict({"changes": changes, "digest": effect["digest"], "names": effect["names"]},
                               **team_plan_kept(changes, effect)), sort_keys=True, ensure_ascii=False)
        old = read_row("SELECT * FROM needs WHERE team_plan IS NOT NULL AND answer IS NULL ORDER BY id DESC LIMIT 1")
        nid, t0 = unused_id("needs"), now()
        picks = json.loads(options)[:-1]
        # owner API 1.269: the plan is the manager's own, so the card marks its first yes, the yes of the first of a
        # new agent's names, as the answer that the manager recommends (the owner, 20 November 2026: one recommended
        # answer on every card)
        head = (f"Raised N-{nid}. The owner's card shows your title and why, and the hub's options ("
                + "; ".join(picks) + "; No), the first marked as the answer that you recommend, and Details. Only a "
                "press of a yes option, in Founderizer on the Mac or a "
                "PC, makes the change: the hub checks it again then, makes it, and tells you what it did. No, or an "
                "answer in words, changes nothing, and its words come to you.")
        if steps:               # owner API 1.404: the two questions, the yes with no name and then the name
            head = (f"Raised N-{nid}. The owner's card shows your title and why, Details, and two questions: Add, "
                    f"with the hub's options ({picks[0]}; No), then Name, \"Which name?\", with the names ("
                    + "; ".join(steps[1]["options"]) + "), the first of each marked as the answer that you recommend. "
                    "Only a press of the yes and then of a name, in Founderizer on the Mac or a PC, makes the change "
                    "with that name: the hub checks it again then, makes it, and tells you what it did. No, or an "
                    "answer in words at either question, changes nothing, and its words come to you.")
        text = (head +
                (f" It replaces N-{old['id']}." if old else "") +
                " A new plan replaces this card; withdraw_need closes it." +
                # the Founderizer team, 21 November 2026: a card "Shorten Marketing's profile" moved its method to a
                # file and removed none of the seven sections that held it, so the profile grew from 16,507 to
                # 19,025 characters, and the card showed only the sections that changed
                "".join(f" The profile of {role} goes from {was:,} to {size:,} characters." +
                        (" It grows. If this plan moves a section's words to a file, give that section again with "
                         "an empty text, which removes it; a required section takes shorter words." if size > was
                         else "") for role, was, size in effect["sizes"]))
        with transaction():
            DB.execute("INSERT INTO needs(id,title,why,todo,raised,by,options,details,team_plan,ask,recommended,"
                       "step_list) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                       (nid, title, why, "", t0, agent, options, details, kept,
                        ask or (old["ask"] if old and not own else None), picks[0],
                        need_step_list(steps) if steps else None))
            if old:     # the old card leaves, and the owner's talk under it moves along, as at a replaces
                DB.execute("UPDATE needs SET answer=?, answered=?, answered_by=?, replaced_by=? WHERE id=? AND "
                           "answer IS NULL", (f"Replaced by {shown_role(agent)} with a new plan: {title}", t0, agent, nid,
                                              old["id"]))
                DB.execute("UPDATE need_talk SET need=? WHERE need=?", (nid, old["id"]))
            keep_command(command, {"text": text}, t0)
    log(agent, f"raised N-{nid} for the reason decision: a team change, which the owner's own words keep for them")
    emit("owner", "notify", f"Needs you: {title}")      # the Mac's notice; no phone ring (ping_need): the phone has no
    return text                                         # Details, so it cannot press this card


def team_plan_kept(changes, effect):
    """What the kept plan of a card of profile changes holds besides its changes (rule B, the design's 3.1): base, the
    text of each section that it changes as it was ([agent, key, title, text or None]); edits, its edit digest
    (team_plan_edits); access, the card's list "Access this change gives". {} for every other plan, which no rebase
    moves and no No of the owner's holds (rule C)."""
    if not all(c["kind"] == "profile" for c in changes):
        return {}
    old = {p["agent"]: p["sections"] for p in effect["profiles"]}
    base = [[c["agent"], s["key"], s["title"],
             next((x["text"] for x in old.get(c["agent"]) or [] if section_same(x, s)), None)]
            for c in changes for s in c["sections"]]
    return {"base": base, "edits": team_plan_edits(effect["profiles"])[1], "access": effect["access"]}


def team_rebase_text(b0, plan, now_):
    """The plan's text of a section moved from its base B0 onto its text now (rule B, the design's 3.2): the text now
    with the plan's hunks, when at least one line of B0 that is not empty stands between each hunk of the plan and each
    hunk of the owner's; else None. Bounded as the card's diff is (team_diff_ops)."""
    base, mine, his = (str(x).split("\n") for x in (b0, plan, now_))
    ours = [o for o in team_diff_ops(base, mine) if o[0] != "equal"]
    theirs = team_diff_ops(base, his)
    for _, a1, a2, _, _ in ours:
        for op, b1, b2, _, _ in theirs:
            if op == "equal":
                continue
            lo, hi = (a2, b1) if a2 <= b1 else (b2, a1) if b2 <= a1 else (0, 0)
            if not any(x.strip() for x in base[lo:hi]):
                return None
    out = list(his)
    for _, a1, a2, j1, j2 in reversed(ours):
        region = next((o for o in theirs if o[0] == "equal" and o[1] <= a1 and a2 <= o[2]), None)
        if region is None:
            return None
        at = region[3] - region[1]
        out[a1 + at:a2 + at] = mine[j1:j2]
    return "\n".join(out)


def team_plan_held(b0, plan, now_):
    """True when the text now holds the plan's change of a section already: each line that the plan gives is there,
    and no line that it takes out."""
    base, mine, his = ([x for x in str(t or "").split("\n") if x.strip()] for t in (b0, plan, now_))
    gone = [x for x in base if x not in mine]
    return all(x in his for x in mine if x not in base) and not any(x in his for x in gone)


def team_plan_rebase(plan, options, name=None):
    """Rule B (the design's 3.2): a team card's plan of profile changes whose profile changed after the card, moved
    line by line onto the profile of now. (the rebased plan, its effect), or (None, (why, agent)): why "overlap" when
    the owner's edit and the plan's meet or touch, or the owner removed or renamed a section that it changes;
    "already" when the profile holds the plan's change already; None for a plan that no rebase moves (another kind, a card of before
    this release, another access, other options or other edits). The rebased plan's edits, yes options and access are
    the card's, so a press of it makes the same change, on lines that the owner did not touch."""
    if not plan.get("base") or not plan.get("edits") or any(c.get("kind") != "profile" for c in plan["changes"]):
        return None, (None, None)
    rev = kit_revision(fresh=True)
    if not rev:
        raise team_unread()
    base = {(a, k, order_title(t) if k == "other" else ""): text for a, k, t, text in plan["base"]}
    changes, moved, held, overlap = [], None, True, None
    for c in plan["changes"]:
        n = c["agent"]
        try:
            view = profile_view(n, rev, strict=True)
        except KitUnread:
            raise team_unread() from None
        if view["sha256"] is None:
            return None, (None, n)
        if view["sha256"] == c.get("base_sha256"):
            changes.append(c)
            held = False
            continue
        moved, sections = n, []
        for s in c["sections"]:
            probe = (n, s["key"], order_title(s["title"]) if s["key"] == "other" else "")
            if probe not in base:
                return None, (None, n)
            b0 = base[probe]
            now_ = next((x["text"] for x in view["sections"] if section_same(x, s)), None)
            if not team_plan_held(b0, s["text"], now_):
                held = False
            if now_ == b0:
                sections.append(s)
                continue
            text = None if b0 is None or now_ is None or not s["text"].strip() else \
                team_rebase_text(b0, s["text"], now_)
            overlap = overlap or (n if text is None else None)
            sections.append(dict(s, text=text or ""))
        changes.append(dict(c, base_sha256=view["sha256"], sections=sections))
    if moved is None:
        return None, (None, None)
    if held:                    # the owner made this change already: the card has nothing left to do
        return None, ("already", moved)
    if overlap:
        return None, ("overlap", overlap)
    try:
        effect = team_plan_effect(changes, name)
    except TeamPassing:
        raise
    except ToolError:
        return None, (None, moved)
    if team_plan_edits(effect["profiles"])[1] != plan["edits"] or effect["access"] != plan["access"] or \
            [x.strip() for x in effect["options"]] != options:
        return None, (None, moved)
    return dict(plan, changes=changes, digest=effect["digest"], **team_plan_kept(changes, effect)), effect


def team_profile_subject(agent):
    """The subject of the newest commit that changed the agent's profile, which says who changed it, or ""."""
    rev = kit_revision(fresh=True)
    code, out, _ = git_kit("log", "-1", "--format=%s", rev, "--", f"profiles/{agent}.md") if rev else (1, "", "")
    return out.strip() if code == 0 else ""


def team_plan_moved_close(need, why, reason):
    """The close of a team card that no rebase moved (rule B): the overlap and "already" words, else the reason."""
    kind, n = why
    if kind == "overlap":
        team_plan_close(need, None, said=(
            f"[hub] N-{need['id']} is closed: the profile of {shown_role(n)} changed in the same lines after it "
            f"({team_profile_subject(n)}). This change is the owner's newer word, and the plan is not the version that "
            f"you read: read the profile again before a new plan."))
    elif kind == "already":
        team_plan_close(need, "This change is in the profile already.", answer=TEAM_ALREADY_WORDS, said=(
            f"[hub] Your team card N-{need['id']} ({need['title']}) is closed: this change is in the profile already. "
            f"Do nothing for it."))
    else:
        team_plan_close(need, reason)


def team_press_hand(effect, hand):
    """None when a press of a team card's yes may make this effect with this hand (request_hand), else the 409 that
    refuses it: a plan that removes an agent with its chat accounts takes the owner's own hand, as the removal of an
    agent or of an account does (outside_bind_allowed, UI-API.md 1.395). The card stays for the owner's press. At the
    press only, for each effect that it makes: the plan's own, and the plan that rule B moved (team_plan_rebase). The
    steps after the press (team_plan_steps) can move the plan again with no hand, which holds while rule B moves only a
    plan of profile changes, which removes no agent."""
    if effect["after"].get("left") and not outside_bind_allowed(hand, "chat_account"):
        hand_refused(hand, "chat_account_from_tool", "a team plan's removal of an agent with its chat accounts")
        return (409, refusal_words.answer("chat_account_from_tool"))
    return None


def team_press(need, choice, value, device, connection, stepped=None, hand=None):
    """The owner's answer of a team card, under the answer's lock and before it is written (phone_submit): None for an
    answer that goes on as every answer does (No, or words that are not a yes option), a (status, answer) that refuses
    it, or {"name"} for a press of a yes option that passed the plan's second check. A client that shows no Details
    is refused first, for words that are a yes option's own words too. A refusal that can pass by itself leaves the
    card for a later press; any other, and a fact of the card that changed, closes it, so the owner never sees a yes
    that did nothing. device: the owner device that the route checked (phone_submit), None for the owner's computer,
    whose class decides: never a lookup of the address after the answer's wait.
    stepped: the indexes of a card with steps (owner API 1.404), whose step 1 is the yes with no name and No, and step
    2 the names: a yes is the whole press [0, k], and its name is the plan's k-th. No (choice 1) and words close the
    card and change nothing; need_step_answer refused words that are an option's words before this.
    hand: the answer's own (request_hand): a plan that removes an agent with its chat accounts takes the owner's own
    hand, as the removal of an agent or of an account does (outside_bind_allowed, UI-API.md 1.395)."""
    plan = team_card(need)
    if plan is None:
        return None
    if need_steps(need) is not None:
        if not stepped or len(stepped) != 2 or stepped[0] != 0:
            return None                 # No, or the owner's words at either question
        named = stepped[1]
    else:
        yes = need_options(need)[:-1]
        if choice is None:
            said = door_answer_words(value or "")
            if not (said and any(said == door_answer_words(p) for p in yes)):
                return None             # words of the owner's own, which close the card and change nothing
        elif choice >= len(yes):
            return None                 # No: the card closes with the owner's answer, and nothing changes
        named = choice
    if connection is not None or owner_device_class(device) not in TEAM_PRESS_CLIENTS:
        return (409, {"error": TEAM_PRESS_WHERE})
    if named is None:
        return (409, {"error": TEAM_PRESS_WORDS})
    name = plan["names"][named] if plan.get("names") else None
    try:
        effect = team_plan_effect(plan["changes"], name)
        reason = None if effect["digest"] == plan["digest"] else TEAM_PLAN_CHANGED
    except TeamPassing as e:
        return (409, {"error": TEAM_PRESS_LATER.format(why=e.owner)})
    except ToolError as e:
        reason = str(e)
    if reason is None:
        return team_press_hand(effect, hand) or {"name": name}
    try:        # rule B: a profile that the owner changed in other lines takes the same change
        moved, why = team_plan_rebase(plan, need_options(need), name)
    except TeamPassing as e:
        return (409, {"error": TEAM_PRESS_LATER.format(why=e.owner)})
    if moved:
        return team_press_hand(why, hand) or {"name": name, "plan": moved}
    team_plan_moved_close(need, why, reason)
    return (409, {"error": TEAM_PRESS_CHANGED.format(by=shown_role(need["by"]))})


def team_answer_note(need, choice, stepped=None):
    """The hub's words after the owner's answer of a team card, for the manager's event (owner_message_rows note), or
    None for every other item: what happens now, so that the manager does not do it a second time. stepped: the
    indexes of a card with steps (owner API 1.404): a whole press [0, k] is a yes, which team_press checked; a list
    that ends before the names is words at the question Name."""
    plan = team_card(need)
    if plan is None:
        return None
    steps = need_steps(need)
    made = (stepped is not None and len(stepped) == len(steps) and stepped[0] == 0) if steps is not None else \
        choice is not None and choice < len(need_options(need)) - 1
    if made:
        return " The hub makes this plan now, and tells you what it did: do nothing for it yourself."
    if steps is not None and stepped:
        return (" Nothing changed: the owner wrote their own words at the question Name. If their words are a name for "
                "the new agent, write a new plan (change_team) with that name in names; if they ask for another "
                "change, write a new plan; if they ask you something, answer in a new item.")
    return (" Nothing changed. If the owner's words ask for another change, write a new plan (change_team); if they "
            "ask you something, answer in a new item.")


def team_plan_close(need, reason, answer=TEAM_CLOSED_WORDS, said=None):
    """The hub closes a team card whose plan cannot be made (at the press, team_plan_sweep): the owner's card says it
    in plain words (answer), and the manager hears the reason, or the words said."""
    t0 = now()
    said = said or (f"[hub] Your team card N-{need['id']} ({need['title']}) is closed: {reason} Nothing changed. Read "
                    f"the fleet again, and write a new plan if it is still needed.")
    with transaction():
        DB.execute("UPDATE needs SET answer=?, answered=?, answered_by=? WHERE id=? AND answer IS NULL",
                   (answer, t0, NEED_CLOSED_BY, need["id"]))
        event_rows([(need["by"], "say", None, said, None)], t0)
        log_row("hub", f"closed the team card N-{need['id']}: {reason or said}")


def team_plan_pressed_rows(need, pressed, t0):
    """Inside the owner's answer (phone_submit), with DB.execute only: the owner's press of a team card's yes, which
    passed its check, kept until the plan's steps are done (team_plans_pressed)."""
    in_transaction("team_plan_pressed_rows")
    DB.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
               (TEAM_PLAN_MARK + str(need["id"]), json.dumps({"step": "pressed", "name": pressed["name"],
                                                                "at": t0, "tries": 0}, sort_keys=True)))
    # owner API 1.280: the card says that the hub makes its plan now, from the same write as its mark
    DB.execute("UPDATE needs SET team_state=?, team_reason=NULL WHERE id=?", (TEAM_MAKING, need["id"]))
    if pressed.get("plan"):     # rule B: the press makes the rebased plan, which the card keeps from this write on
        DB.execute("UPDATE needs SET team_plan=? WHERE id=?",
                   (json.dumps(pressed["plan"], sort_keys=True, ensure_ascii=False), need["id"]))


def team_plan_end(nid, state, reason=None):
    """The end of a pressed plan (owner API 1.280): its mark leaves kv, and its card says how it ended, made or not
    made with the hub's reason in the owner's words. Both in one transaction: a stop between them would leave a card
    that says making with no mark, and no later pass would end it. The write of the card's row moves the mark of its
    block (row_triggers), so an app that kept the answered item reads it again."""
    with transaction():
        DB.execute("DELETE FROM kv WHERE k=?", (TEAM_PLAN_MARK + str(nid),))
        DB.execute("UPDATE needs SET team_state=?, team_reason=? WHERE id=?", (state, reason, nid))


def team_plans_pressed():
    """Each pressed team plan whose steps are not all done: after the owner's answer, outside its transaction and its
    LOCK; once a minute from tick (team_plans_retry), under the tick's LOCK; and at the hub's start for one that a stop
    cut. A plan's commit
    is a write of the hub's own files, so a pass runs in their turn (kit_lock): from outside LOCK it waits for an
    owner's write that runs its git now. A pass that fails counts in the plan's mark, which keeps its last fault, and
    the manager hears it at the first failed pass and again at the TEAM_PLAN_TRIES-th. A plan that git says has no
    commit on the ref stops after TEAM_PLAN_TRIES passes (team_plan_droppable); one whose commit is, or may be, on the
    ref never does, and the hub says it again then. The card of a plan that stops says so (team_plan_end)."""
    for row in read_rows("SELECT k FROM kv WHERE k>=? AND k<? ORDER BY k", (TEAM_PLAN_MARK, TEAM_PLAN_MARK[:-1] + ";")):
        team_plan_ahead(int(row["k"][len(TEAM_PLAN_MARK):]))      # its repositories' reading and list, before the lock
    with kit_lock():
        for row in read_rows("SELECT k, v FROM kv WHERE k>=? AND k<? ORDER BY k",
                             (TEAM_PLAN_MARK, TEAM_PLAN_MARK[:-1] + ";")):
            nid = int(row["k"][len(TEAM_PLAN_MARK):])
            try:
                team_plan_steps(nid, json.loads(row["v"]))
            except Exception as e:      # the next pass tries again
                current = kv_get(row["k"])  # a step may have moved the mark first, or ended it and then raised
                if current is None:
                    continue
                mark = json.loads(current)
                mark["tries"] = mark.get("tries", 0) + 1
                said = clip(e.owner if isinstance(e, TeamPassing) else f"{type(e).__name__}: {e}", 300)
                mark["last"] = said
                print(f"WARNING: the plan that the owner pressed on N-{nid} stopped at {mark.get('step')}: {said}",
                      flush=True)
                if mark["tries"] >= TEAM_PLAN_TRIES and team_plan_droppable(nid, mark):
                    # owner API 1.280: the card says it too. A fault that can pass has words for the owner; the
                    # words of any other fault are a program's, and stay with the manager
                    why = f", the last time because {clip(e.owner, 200)}" if isinstance(e, TeamPassing) else ""
                    team_plan_end(nid, TEAM_NOT_MADE, TEAM_NOT_MADE_TRIES.format(
                        tries=mark["tries"], why=why, by=shown_role(manager_name())))
                    emit(manager_name(), "say", f"[hub] The plan that the owner pressed on N-{nid} could not be made "
                         f"in {TEAM_PLAN_TRIES} tries, so the hub stopped it: {said}. Nothing changed. Tell the owner "
                         f"in one line, and write a new plan when it can work.")
                    continue
                kv_set(row["k"], json.dumps(mark, sort_keys=True))
                if mark["tries"] in (1, TEAM_PLAN_TRIES):
                    emit(manager_name(), "say", f"[hub] The plan that the owner pressed on N-{nid} waits: {said}. The "
                         f"hub tries it again once a minute" + (", and its commit is made, so it ends the steps after "
                                                                 "it" if mark.get("step") == "committed" else "") +
                         ". Tell the owner in one line.")


def team_plan_droppable(nid, mark):
    """True when no commit of a failing plan can be on the ref, so that its last try may drop it: its step is pressed,
    or it is committing and git says that the ref holds no commit of it. A commit that fails before its push leaves
    each pass at committing, and this is how such a plan still stops. A git fault keeps the plan, because then the
    commit may be there."""
    if mark.get("step") == "pressed":
        return True
    if mark.get("step") != "committing":
        return False
    try:
        return team_plan_commit_of(nid) is None
    except Exception:       # git cannot say, so the commit may be on the ref
        return False


TEAM_PLAN_MARKS = "SELECT 1 FROM kv WHERE k>=? AND k<?"     # with kv_range(TEAM_PLAN_MARK): the pressed plans


def team_plans_retry(t0):
    """From tick, inside LOCK: one pass over the pressed plans, at most once in TEAM_PLAN_EVERY seconds, while one is
    there. A pass while an owner's write runs (kit_flying) waits for the next tick: LOCK alone never waits
    for that write, so the plan's commit would be refused (KIT_BUSY) and count as a failed try."""
    if kit_flying() or not read_row(TEAM_PLAN_MARKS + " LIMIT 1", kv_range(TEAM_PLAN_MARK)):
        return
    last = kv_get(TEAM_PLAN_RETRY)
    if last and 0 <= t0 - float(last) < TEAM_PLAN_EVERY:
        return
    kv_set(TEAM_PLAN_RETRY, str(t0))
    team_plans_pressed()


def team_plan_head(nid, digest):
    """The words that begin the subject of a plan's commit: its card and its plan's digest. A card number alone can
    come back after the hub's database is restored from an older backup (unused_id keeps its floor in that
    database), and an old plan's commit would then pass for the new plan's."""
    return f"Manager's plan, on the owner's yes to N-{nid} ({digest[:16]}):"


def team_plan_commit_of(nid, known=None):
    """The commit of the configuration ref that made the plan of this card, or None, while no later commit of the ref
    reverts it (the hub's own undo of a push that it could not take in, undo_kit_push, is such a commit, and its
    subject names the plan too; a revert of that revert makes the plan again, and so on). known: the commit that the
    mark kept, checked by its ancestry, so that no window of commits can lose it; without it, the newest of the last
    commits whose subject begins with the plan's own words (team_plan_head), which a stop between the commit and its
    mark leaves."""
    plan = team_card(read_row("SELECT team_plan FROM needs WHERE id=?", (nid,)))
    if plan is None:
        return None
    rev = kit_revision(fresh=True)
    passing = TeamPassing("The hub cannot read its configuration now.", "the hub cannot read its configuration now")
    if not rev:
        raise passing
    head = team_plan_head(nid, plan["digest"])
    own = kit_own_commits()             # only the hub's own commits name or undo a plan (Door's readers of round 8)
    if own.unread:                      # the floor's commits unread: no "not made" on that (my reader, rounds 13-14)
        raise passing
    if known is None:
        code, out, _ = git_kit("log", "-z", "--encoding=none", "-n", "500", "--format=%H%x1f%ae%x1f%s", rev,
                               errors="surrogateescape")
        if code != 0:
            raise passing
        records = lifecycle.log_records(out)
        if records is None:
            raise passing
        known = next((h for h, _, subject, _ in records if h in own and subject.startswith(head)), None)
        if known is None:
            return None
    else:
        code, _, err = git_kit("merge-base", "--is-ancestor", known, rev)
        if code == 1 and not err or code == 128 and "not a valid commit" in err.lower():
            return None                 # not on the ref as it stands, or the ref has no such commit any more
        if code != 0:
            raise passing               # a git fault or a timeout says nothing about the plan
    code, out, _ = git_kit("log", "-z", "--encoding=none", "--format=%H%x1f%ae%x1f%s", f"{known}..{rev}",
                           errors="surrogateescape")
    if code != 0:
        raise passing
    records = lifecycle.log_records(out)
    if records is None:
        raise passing
    subjects = [subject for h, _, subject, _ in records if h in own]
    # each revert in the chain since it turns the plan off or on again: the hub's undo, a person's undo of that
    # undo, the hub's undo of that one, ... A revert of a revert says Reapply since git 2.43, and Revert "Revert before
    flips = sum(bool(re.match(r'(?:(?:Revert|Reapply) ")+' + re.escape(head), x)) for x in subjects)
    return None if flips % 2 else known


def team_plan_steps(nid, mark):
    """One pass over a pressed plan's steps, from where its mark stands: pressed (the checks and the commit),
    committing (a commit that a stop may have cut), committed (the steps after it). Each step writes its mark before
    the next, and each step after the commit does nothing a second time. A plan that cannot be made, or whose facts
    changed since the press, is dropped, and the manager hears it; one that can be made later raises (TeamPassing).
    Each end, made or not, is on the plan's card in the write that takes its mark away (team_plan_end, owner API
    1.280), and the card says making until then.
    A mark whose card row is gone is cleared: no path deletes a team card's row (only a secret request's and a
    conversation's open item go), and a restore puts back the database whole, so a card and its mark come back
    together."""
    key = TEAM_PLAN_MARK + str(nid)
    need = read_row("SELECT * FROM needs WHERE id=?", (nid,))
    plan = team_card(need)
    if plan is None:
        return kv_set(key, None)
    if need["team_state"] != TEAM_MAKING:       # a plan that was pressed before owner API 1.280 and waits since
        q("UPDATE needs SET team_state=?, team_reason=NULL WHERE id=?", (TEAM_MAKING, nid))
    if mark["step"] == "committing":
        commit = team_plan_commit_of(nid)
        if commit:
            mark.update(step="committed", commit=commit)
        else:
            mark.update(step="pressed")         # nothing reached the configuration ref, or the hub undid it
        kv_set(key, json.dumps(mark, sort_keys=True))
    if mark["step"] == "pressed":
        moved = None
        try:
            effect = team_plan_effect(plan["changes"], mark.get("name"))
            if effect["digest"] != plan["digest"]:
                raise ToolError("Something that it touches changed after the owner's press: its people, its chat "
                                "accounts, its access, a line, a title or a file.")
        except TeamPassing:
            raise
        except ToolError as e:
            # rule B: an edit of the owner's between the press and this step, in other lines, takes the same change
            moved, effect = team_plan_rebase(plan, need_options(need), mark.get("name"))
            if moved is None:
                team_plan_end(nid, TEAM_NOT_MADE, TEAM_NOT_MADE_CHANGED.format(by=shown_role(need["by"])))
                emit(need["by"], "say", f"[hub] The owner pressed yes on N-{nid} ({need['title']}), but the hub did "
                     f"not make the plan: {e} Nothing changed. Tell the owner in one line.")
                return None
            plan = moved
        if (effect["after"] or {}).get("added"):        # D143: no yes of an earlier agent of the name, before the commit
            with transaction():
                action_yes_forget([effect["after"]["added"]["agent"]])
        mark.update(step="committing", after=effect["after"], job=effect["job"], said=effect["said"])
        with transaction():     # the rebased plan in the write of the mark, so team_plan_commit_of finds its commit
            if moved:
                DB.execute("UPDATE needs SET team_plan=? WHERE id=?",
                           (json.dumps(moved, sort_keys=True, ensure_ascii=False), nid))
            kv_set_rows(key, json.dumps(mark, sort_keys=True))
        data = (json.dumps(effect["team"], indent=2) + "\n").encode()
        commit = commit_kit_file("team.json", data, f"{team_plan_head(nid, plan['digest'])} "
                                 f"{'; '.join(effect['said'])}", more=effect["files"] or None)
        mark.update(step="committed", commit=commit)
        kv_set(key, json.dumps(mark, sort_keys=True))
    if mark["step"] == "committed":
        if team_plan_commit_of(nid, mark["commit"]) != mark["commit"]:
            team_plan_end(nid, TEAM_NOT_MADE, TEAM_NOT_MADE_UNDONE.format(by=shown_role(need["by"])))
            emit(need["by"], "say", f"[hub] The commit of the plan that the owner pressed on N-{nid} ({need['title']}) "
                 f"is not in the configuration any more (an undo of it, or a ref without it), so the hub stopped the "
                 f"plan. Read the team as it stands now (see_team), and tell the owner in one line.")
            return None
        team_plan_after(nid, need, mark)
        team_plan_end(nid, TEAM_MADE)
    return None


def team_plan_after(nid, need, mark):
    """The steps after a plan's commit, each of which does nothing a second time: the team as it stands now (its HEAD,
    which holds the plan's commit and every write after it) applies, a removal's rows and job (removed_after), an
    add's install job and first message, and the updates of the machines whose Fleet files changed; then one message
    to the manager. A job of the plan is kept by its card, so that its failure reaches the manager (team_plan_job)."""
    t0, commit, after, rev = now(), mark["commit"], mark["after"], kit_revision(fresh=True)
    data = git_blob(rev, "team.json")
    if data is None:
        raise TeamPassing("The hub cannot read team.json now.", "the hub cannot read its configuration now")
    team = json.loads(data)
    removed, added, done = after.get("removed"), after.get("added"), None
    given_repos = [what for kind, what in (resource_parts(rid) for rid, _ in (added or {}).get("access") or [])
                   if kind == "repo"]
    before = readiness_holders_before(given_repos)
    if removed:
        n = removed["agent"]
        old = read_row("SELECT id FROM server_jobs WHERE agent=? AND kind='remove' AND created>=? ORDER BY id DESC "
                       "LIMIT 1", (n, mark["at"]))
        done = removed_after(team, n, removed["entry"], removed["server"], removed["serviced"], commit, t0,
                             after.get("left") or [], job=old["id"] if old else None,
                             why=", on the owner's yes to the manager's plan")
    else:
        apply_team(team, left=after.get("left") or [])
    if added:
        n = added["agent"]
        # The record is the control (resource_record): each grant of the new agent's access has its row, by the owner,
        # whose press gave it, with the plan's commit; a second run of these steps finds the row of that commit and
        # writes none again, also after a take-back or a change of level since the first run
        given = [(rid, level) for rid, level in added.get("access") or []
                 if not read_row("SELECT 1 FROM resource_grants WHERE resource=? AND agent=? AND revision=?",
                                 (rid, n, commit))]
        if given:
            with transaction():
                for rid, level in given:
                    resource_record(rid, n, level, "owner", commit, t0)
        for held in before.values():    # the agent is new with this plan, also at a second run of these steps
            held.pop(n, None)
        try:                            # route "import" of a project's readiness record (G-19 step 5): checks only read
            readiness_granted(before)
        except Exception:
            print_fault()
        first = first_agent_after(n, team)
        if not kv_get(AGENT_FIRST_MESSAGE + n):
            # it writes to the owner first, once (agent_first_message_sweep); the first agent does not, because the
            # manager asks the owner its question after the first result (P5 3.4)
            kv_set(AGENT_FIRST_MESSAGE + n, "none" if first else "wait")
        old = read_row("SELECT id FROM server_jobs WHERE agent=? AND kind='install' AND created>=? ORDER BY id DESC "
                       "LIMIT 1", (n, mark["at"]))
        done = old["id"] if old else ins("INSERT INTO server_jobs(server,kind,agent,runtime,state,created,updated,was) "
                                         "VALUES(?,?,?,?,?,?,?,?)", (added["server"], "install", n, added["runtime"],
                                                                     "queued", t0, t0, None))
    if done and read_row(f"SELECT 1 FROM server_jobs WHERE id=? AND state IN ({','.join('?' * len(JOB_OPEN))})",
                         (done, *JOB_OPEN)):
        kv_set(TEAM_PLAN_JOB + str(done), str(nid))         # a job that ended already is no plan's any more
    for c in (team_card(need) or {}).get("changes") or []:      # a long profile's count starts from the plan's number
        if c.get("kind") == "profile" and isinstance(c.get("agent"), str):
            code, when, _ = git_kit("log", "-1", "--format=%ct", commit)       # the same at a second run of these steps
            when = float(when) if code == 0 and when.strip().isdigit() else t0
            try:                        # an owner's save between two runs of these steps keeps its later time
                when = max(when, float(kv_get(PROFILE_CHANGED + c["agent"]) or 0))
            except (TypeError, ValueError):
                pass
            kv_set(PROFILE_CHANGED + c["agent"], when)
            profile_orders_ended(c["agent"])    # F15: the owner pressed this profile, which is their word again
            data = git_blob(commit, f"profiles/{c['agent']}.md")
            if data is None:            # the plan wrote it, so git did not answer: one more ask is better than none
                kv_set(PROFILE_LONG + c["agent"], None)
            else:
                profile_long_after(c["agent"], parse_profile(data.decode("utf-8", "replace")), ask=False)
    browser_changed = after.get("browser_changed") or []
    for n, want in browser_changed:
        kv_set(BROWSER_DEFAULT + n, None)
        if not want:
            kv_set(f"default_desktop:{n}", 2)
    names = list(agents()) if after.get("profiles") else sorted(set(after.get("moved") or []) |
                                                                {n for n, _ in browser_changed})
    updates = [n for n in names if request_update(n, rev) == "requested"]
    jobs = ""
    if added:
        jobs = (f" The install of {added['agent']} on {added['server']} runs now (job {done}); then its page in "
                f"Founderizer asks the owner for its sign-in, and checks and starts it.")
        held = [resource_parts(rid) + (level,) for rid, level in added.get("access") or []]
        if held:
            jobs += (f" It holds {', '.join(resource_phrase(k, w, team) for k, w, _ in held)} from its first task "
                     f"session, on the owner's yes." +
                     door_round_next(door_lacks(added["agent"], [w for k, w, _ in held if k == "repo"])))
            if any(k == "repo" and level == "deploy" for k, _, level in held):
                # as grant_access says it: this one level also needs a step of the owner's on GitHub
                jobs += f" {DEPLOY_APP_NOTE[0].upper()}{DEPLOY_APP_NOTE[1:]}."
    elif removed and done:
        jobs = f" The removal job of {removed['agent']} on {removed['server']} runs now (job {done})."
    emit(need["by"], "say", f"[hub] The owner pressed yes on N-{nid} ({need['title']}), and the hub made your plan: "
         f"{'; '.join(mark.get('said') or [])}. Commit {commit[:12]}.{jobs} Each agent whose profile changed reads it "
         f"at its next session's start.")
    log("hub", f"made the plan of N-{nid} in {commit[:12]}" + (f"; updates asked of {', '.join(updates)}"
                                                               if updates else ""))


def team_plan_job(job, state, detail=None):
    """A job of a server ended (its service's report, or expire_server_jobs for a service that stopped answering): when
    a team plan made it, the plan forgets it, and a failure reaches the manager, once."""
    key = TEAM_PLAN_JOB + str(job)
    nid = kv_get(key)
    if not nid or state not in ("done", "failed"):
        return
    kv_set(key, None)
    row = read_row("SELECT * FROM server_jobs WHERE id=?", (job,))
    if state == "failed" and row:
        emit(manager_name(), "say", f"[hub] The {row['kind']} job of {row['agent']} on {row['server']}, from the plan "
             f"that the owner pressed on N-{nid}, failed: {clip(detail or row['detail'] or 'no detail', 300)}. The "
             f"owner sees it on that agent's page in Founderizer, with Try again: tell the owner in one line what it "
             f"needs.")


TEAM_PLANS_OPEN = "SELECT 1 FROM needs WHERE team_plan IS NOT NULL AND answer IS NULL"     # an open team card


def team_plan_sweep(t0):
    """The open team card, at most once in TEAM_PLAN_EVERY seconds: a card whose plan cannot be made any more, or whose
    facts changed since the card, closes by itself, and the manager hears it. A refusal that can pass by itself leaves
    the card for the press. tick runs it under LOCK, which the close needs too."""
    if not read_row(TEAM_PLANS_OPEN + " LIMIT 1"):
        return                          # no team card is open: the sweep writes nothing
    last = kv_get(TEAM_PLAN_SWEEP)
    if last and 0 <= t0 - float(last) < TEAM_PLAN_EVERY:
        return
    kv_set(TEAM_PLAN_SWEEP, str(t0))
    need = read_row("SELECT * FROM needs WHERE team_plan IS NOT NULL AND answer IS NULL ORDER BY id DESC LIMIT 1")
    plan = team_card(need)
    if plan is None:
        return
    reason = None
    for name in plan.get("names") or [None]:        # each yes of an add card: one that can be made keeps the card
        try:
            if team_plan_effect(plan["changes"], name)["digest"] == plan["digest"]:
                return
            reason = TEAM_PLAN_CHANGED
        except TeamPassing:
            return
        except ToolError as e:
            reason = str(e)
    try:        # rule B: it never makes a plan, it moves the card onto the new profile with the same change
        moved, why = team_plan_rebase(plan, need_options(need)) if not plan.get("names") else (None, (None, None))
    except TeamPassing:
        return
    with LOCK:
        now_open = read_row("SELECT * FROM needs WHERE id=? AND answer IS NULL", (need["id"],))
        if now_open and moved:
            team_plan_move(now_open, moved, why)
        elif now_open:
            team_plan_moved_close(now_open, why, reason)


def team_plan_move(need, plan, effect):
    """Rule B at the sweep: the open team card goes onto the profile of now with the same change, in place (the same
    id, talk, awaits, title and time), with its new plan and Details. The write of its row moves the mark of its block,
    so the owner's app reads it again; nothing notifies, and the manager learns who changed the profile."""
    words = f"\n\n**{shown_role(need['by'])}'s words**\n\n"
    kept = need["details"] or ""
    details = effect["details"] + (kept[kept.index(words):] if words in kept else "")
    was = {c["agent"]: c.get("base_sha256") for c in (team_card(need) or {}).get("changes") or []}
    moved = next((c["agent"] for c in plan["changes"] if c.get("base_sha256") != was.get(c["agent"])),
                 plan["changes"][0]["agent"])
    t0 = now()
    with transaction():
        DB.execute("UPDATE needs SET team_plan=?, details=? WHERE id=? AND answer IS NULL",
                   (json.dumps(plan, sort_keys=True, ensure_ascii=False), details, need["id"]))
        event_rows([(need["by"], "say", None, f"[hub] The profile of {shown_role(moved)} changed after N-{need['id']} "
                     f"({team_profile_subject(moved)}). The hub moved N-{need['id']} onto the new profile, with the "
                     f"same change. Do nothing for it, and do not raise it again.", None)], t0)
        log_row("hub", f"moved the team card N-{need['id']} onto the profile of {moved} of now")


# What the manager reads when the folder of its grant_access cannot be given, by the code of google_folder_found's
# refusal: the owner's own words say "Connect it again", which is no step of the manager's.
DRIVE_FOLDER_GRANT_WORDS = {
    "drive_folder_account": "{account} is not connected for Google Drive now. Ask the owner with raise_needs_you to "
                            "connect it again, and say what the work needs.",
    "drive_folder_unseen": "{account} cannot open this folder, so it is no folder of that Drive. Give a folder that "
                           "{account} has, or ask the owner with raise_needs_you to share it with {account}.",
    "drive_folder_file": "That is the link of a file, not of a folder: give the folder's link."}
DRIVE_FOLDER_ROOT = ("That is the root of My Drive of {account}, which holds all of it, so it is no folder grant: give "
                     "a folder in it, or the whole Drive by its own rules (drive:{account} without folder).")


def grant_folder_id(a):
    """The ID of the folder that a grant_access call names (google_folder_id), or None when it names none. A
    ToolError for a folder beside another resource than a Drive account, or for words that are no folder's link."""
    if a.get("folder") in (None, ""):
        return None
    if resource_parts(str(a.get("resource") or "").strip().lower())[0] != "drive":
        raise ToolError("folder is one folder of a Drive account: give it with resource drive:<email>.")
    try:
        return google_folder_id(a["folder"] if isinstance(a["folder"], str) else "")
    except ValueError:
        raise ToolError(f"folder is the link of a Drive folder, {DRIVE_FOLDER_LINK.format('<id>')}, or its "
                        f"ID.") from None


def grant_folder_ahead(a):
    """call_tool, before the LOCK of grant_access: (resource, folder ID, the folder as its account reads it or the
    words of why it cannot be given) for a call with a folder, else None. google_folder_found waits for Google, so it
    never runs under LOCK; t_grant_access takes its answer under LOCK only for the same resource and folder, after
    grant_check passed there. When grant_check refuses the call now, nothing asks Google: a manager learns nothing of
    a folder of an account that it may not give."""
    rid = str(a.get("resource") or "").strip().lower()
    try:
        folder = grant_folder_id(a)
        if folder is None or grant_check(str(a.get("agent") or "").strip(), rid, str(a.get("level") or "").strip()
                                         .lower(), folder=True) is not None:
            return None
    except ToolError:
        return None                     # t_grant_access says it, under LOCK
    account = resource_parts(rid)[1]
    try:
        found = google_folder_found({"account": account, "folder": folder}, fresh=True)
        # My Drive's root is a folder to Google, and it holds all of My Drive: grant_check's rules of a whole Drive
        # decide it, so that no folder holder gets it as "one folder"
        if found["id"] == (google.drive_file(google_access(account, "drive"), "root") or {}).get("id"):
            return rid, folder, DRIVE_FOLDER_ROOT.format(account=account)
        return rid, folder, found
    except Refusal as e:
        code = (getattr(e, "extra", None) or {}).get("code")
        return rid, folder, DRIVE_FOLDER_GRANT_WORDS[code].format(account=account) if code in \
            DRIVE_FOLDER_GRANT_WORDS else str(e)
    except ToolError:
        return rid, folder, DRIVE_FOLDER_GRANT_WORDS["drive_folder_account"].format(account=account)
    except google.GoogleError as e:
        return rid, folder, refusal_words.words("drive_folder_google", {"reason": google_why(e)})


def t_grant_access(agent, a):
    """The manager gives one agent one resource of the grantable pool, at a level that the owner's policy allows; with
    a folder, one folder of a Drive account of the pool, up to the account's standing."""
    rid = str(a.get("resource") or "").strip().lower()
    target, level = str(a.get("agent") or "").strip(), str(a.get("level") or "").strip().lower()
    why = str(a.get("why") or "").strip()
    given = grant_folder_id(a)
    refused = grant_check(target, rid, level, folder=given is not None)
    kind, what = resource_parts(rid)
    if refused:
        raise ToolError(refused)
    if len(why) > GRANT_WHY_MAX:
        raise ToolError(f"why is at most {GRANT_WHY_MAX} characters: the one line the owner reads about this grant.")
    guard(agent, why)
    command, stored = agent_write(agent, "grant_access", a, dict(
        {"agent": target, "resource": rid, "level": level, "why": why}, **({"folder": given} if given else {})))
    if stored:          # before the read of the folder: a repeat gets its first answer, whatever Google says now
        return stored["text"]
    phrase, folder, record = resource_phrase(kind, what), None, rid
    if given is not None:
        ahead = CALL.folder
        if not ahead or ahead[:2] != (rid, given):
            raise ToolError("The hub could not read the folder in this call. Call grant_access again.")
        if isinstance(ahead[2], str):
            raise ToolError(ahead[2])
        folder, link = ahead[2]["id"], DRIVE_FOLDER_LINK.format(ahead[2]["id"])
        if level == "write" and ahead[2].get("shared"):
            raise ToolError(f"The folder {link} is shared, so each file in it is shared, and write lets "
                            f"{shown_role(target)} write none of them: give write_shared, or read.")
        # The record of a folder is the folder's own, as the owner's grant writes it (save_google), never a resource id
        phrase, record = f"the {DRIVE_FOLDER_WORD} {link} of {what}", f"drive:{what}/{folder}"
    before = readiness_holders_before([what] if kind == "repo" else [])
    try:
        result = grant_resource(agent, rid, target, level, phrase, folder=folder)
    except Refusal as e:
        raise ToolError(f"The hub refused the grant: {e}") from None
    # The commit of team.json is in force now and cannot join the transaction below, so a hub that dies here leaves
    # the hold given with nothing the owner can read about it. `gave` is therefore the answer of the call that got
    # the hold in force and not of the commit alone: a repeat of the same request_id whose first attempt reached the
    # commit and no further finds no record of it, writes that record, and answers what the first attempt would have.
    gave = result["changed"] or resource_recorded(record, target) != level
    if kind == "repo" and gave:         # route "import" of a project's readiness record (G-19 step 5): checks only read
        if not result["changed"]:       # the repeat of a call that stopped after its commit: the grant is new here
            before.get(what, {}).pop(target, None)
        try:
            readiness_granted(before)
        except Exception:
            print_fault()
    text = (f"{target} {'now has' if gave else 'already had'} {phrase} at level {level}. "
            f"{'Revision ' + result['revision'][:12] + '. ' if gave else ''}"
            f"It gets it in its next task session; a running session keeps what it started with. The grant is the "
            f"authorization: {target} does what this access allows and answers for it, and you answer for giving it. "
            f"The owner reads who gave what to whom in Settings › Apps of the app and takes it back there.")
    moved = f" {shown_role(target)} no longer has the Drive of {result['took_place_of']}: an agent has the Drive of " \
        f"one account." if result.get("took_place_of") else ""
    text += moved + door_round_next(kind == "repo" and door_lacks(target, [what]))
    for row in q(f"SELECT t.id, t.attempt, t.requester, q.id qid, q.access_level want FROM questions q "
                 f"JOIN tasks t ON t.id=q.task WHERE q.access=? AND q.answer IS NULL AND t.owner=? AND "
                 f"t.{OPEN_TASK} ORDER BY t.id", (rid, target)):
        if not level_at_least(kind, level, row["want"]):
            # It asked for more than this grant gives, so a new session would be refused in the same way.
            text += (f" {tref(row['id'])} waits at Q-{row['qid']} for it at {row['want']}, which this grant does not "
                     f"reach: it stays blocked until it holds {row['want']}.")
            continue
        # a question names a Drive account, never a folder of it: the folder may be what its work needs, or not
        text += (f" {tref(row['id'])} waits at Q-{row['qid']} for {resource_phrase(kind, what)}: if this folder is "
                 f"what its work needs, its session cannot use the grant: " if folder else
                 f" {tref(row['id'])} waits at Q-{row['qid']} for it, and its session cannot use the grant: ") + (
                 (f"restart_task(task_id=\"{tref(row['id'])}\", expected_attempt={row['attempt']}, ...) starts it "
                  f"once more in a session that has it." if row["requester"] == agent else
                  f"its requester {row['requester']} restarts it with restart_task, so tell {row['requester']} that "
                  f"the access is there."))
    if kind == "repo" and level == "deploy":
        # The grant is the authorization everywhere else; this one level also needs a step of the owner's on GitHub.
        text += f" {DEPLOY_APP_NOTE[0].upper()}{DEPLOY_APP_NOTE[1:]}."
    missing = (result.get("vault") or {}).get("missing") or []
    if missing:
        text += (" The vault of its machine is not ready for the secret yet: " + ", ".join(missing) +
                 ". Tell the owner if it stays that way.")
    # The owner's own rule makes the manager answerable for giving access, which is the reason giving has to be
    # visible without his looking for it: one record of each grant in his chat with the manager, with no
    # notification, exactly as tell_owner writes one. It names the agent as his apps do, with the manager's reason,
    # and none of the sentences that he had read under every grant before; a grant that changed nothing writes none
    # (the owner, 17 November 2026: "Manager should be capital M - like any other agent name/role", "quieter,
    # clearer, simpler and direct to the point. Dont spam with messages!").
    said = f"I gave {shown_role(target)} {phrase} ({GRANT_LEVEL_WORDS.get(level, level.replace('_', ' '))})" + \
        (f": {full_stop(why)}" if why else ".") + moved
    if kind == "repo" and level == "deploy":
        said += (" GitHub refuses its deploy token until the hub's GitHub App carries the Workflows and Actions "
                 "permissions and you accept them on the App's installation page.")
    t0 = now()
    with transaction():
        if gave:
            resource_record(record, target, level, agent, result["revision"], t0)
            if result.get("took_place_of"):     # the Drive of the other account ended: its own record says so
                resource_record(f"drive:{result['took_place_of']}", target, None, agent, result["revision"], t0)
        keep_command(command, {"text": text}, t0)
        if gave:
            DB.execute("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) VALUES(?,?,?,?,NULL)",
                       (said, f"grant {record} to {target}", t0, agent))
    return text


def report_grants(reports, records, team=None):
    """Owner API 1.236: {report id: the parts of its grant}, for each line of the owner's that says a grant
    (t_grant_access), so that an app shows the lines of one run as one record, with the agent, the resource and the
    level in columns (the owner, 19 November 2026, of eight such lines in a row in his chat with the manager: "Yes,
    draw it", and "A: the card" to its picture). The parts: {"agent", "resource", "kind", "word", "title", "level",
    "words"}.

    **The record of the grant is what makes a line a grant line.** t_grant_access writes the line and one row of
    resource_grants in one transaction, with one time (t0): a report has parts only when such a row of that time
    names the report's agent as the one that gave, and the resource that the report's `about` starts with ("grant
    <resource> to <agent>"). `about` alone is no proof: it is free text of tell_owner, so an agent's own reply could
    say "grant repo:acme/web to nova" and would then be drawn as a row of a record, with its words hidden; no agent
    chooses the time of a report or of a record. The agent, the resource and the level are the record's: a rename of
    the agent moves it, so the app names the agent as it is named now. A removal of the agent deletes its records,
    and its lines then have no parts: an app shows each as the line that it is.

    `title` is the resource in the owner's words (resource_title), `word` what kind of thing it is as the line says
    it (RESOURCE_WORDS: a mail account and a Drive account of one address have one title), and `words` the level as
    the line says it (GRANT_LEVEL_WORDS). A folder of a Drive account (its record is drive:<account>/<folder id>, as
    t_grant_access writes it with a folder) has the folder's link as its title and DRIVE_FOLDER_WORD as its word,
    never its name: Google gives the name, and whoever shares a folder chooses it. `reports`: rows of owner_reports; `records`: rows of resource_grants; `team`: the team of
    the read's moment. It reads no row itself."""
    by_time = {}
    for record in records:
        if record["level"] is not None:         # a row with no level takes a hold back, and no line says that
            by_time.setdefault(record["ts"], []).append(record)
    parts, named, catalog = {}, {}, []
    for report in reports:
        about = report["about"] or ""
        if not about.startswith("grant "):
            continue
        for record in by_time.get(report["created"], ()):
            rid, level = record["resource"], record["level"]
            if record["by"] != report["agent"] or not about.startswith(f"grant {rid} to "):
                continue
            if rid not in named:                # each resource's kind, title and word once for a read
                named.update(grant_names([rid], team, catalog))
            parts[report["id"]] = {
                "agent": record["agent"], "resource": rid, "kind": named[rid][0],
                "word": named[rid][2], "title": named[rid][1],
                "level": level, "words": GRANT_LEVEL_WORDS.get(level, level.replace("_", " "))}
            break
    return parts


def grant_names(rids, team=None, catalog=None):
    """{resource id: (kind, title, word)} of these resources as a grant line names them (report_grants): what kind of
    thing it is, its title in the owner's words, of `team` (the team of the read's moment), and its word: a folder of a
    Drive account has its link as its title and DRIVE_FOLDER_WORD as its word. `catalog`: a list that holds the MCP
    catalog once it was built, so that a read builds it once and not once for each line. The digest of the reports'
    older blocks takes these names too (rows_team, owner API 1.258)."""
    named, catalog = {}, [] if catalog is None else catalog
    for rid in rids:
        kind, what = resource_parts(rid)
        if kind == "tool":              # one build of the MCP catalog for a read, not one for each line
            if not catalog:
                catalog.append(tool_catalog(team or team_read()))
            named[rid] = (kind, (catalog[0].get(what) or {}).get("title") or what, RESOURCE_WORDS[kind])
        elif kind == "drive" and "/" in what and DRIVE_ID.fullmatch(what.rpartition("/")[2]):
            # a folder's ID has no @: the last part of an address with a / in its local part is no folder
            named[rid] = (kind, DRIVE_FOLDER_LINK.format(what.rpartition("/")[2]), DRIVE_FOLDER_WORD)
        else:
            named[rid] = (kind, resource_title(kind, what, team) if kind else rid, RESOURCE_WORDS.get(kind))
    return named


