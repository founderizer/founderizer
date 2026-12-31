# The owner's own MCP server

`owner_mcp.py` is the third face of Founderizer. The first is the Mac app. The second is
`INSTALL-PROMPT.md`, a prompt the customer pastes into the agent they already run. This is the
one that works unattended: **an MCP server that an agent connects to, and then sets a fleet up
and runs it** — it installs a hub, claims it, adds machines and agents, adds MCP servers, hands out
access from the pool, says a goal, reads every check, takes releases and backups, and answers a
Needs-you item.
No person clicks anything.

It is for the owner's own agent: their Claude, or any MCP client. It is not for the fleet's agents —
they have their own server, the `fleet` tools of `hub.py` (RULES.md). This one is the owner's side.
**OWNER-MCP-BOUNDARY.md** is why that sentence holds in the code and not only here: what stops this
server becoming a tool the manager can grant, why nothing refuses it by name, and where the
confirmation of a destructive call goes when there is no window to put it in.

## Give it to an agent

One grant, once. In the agent's MCP configuration, for Claude Code or any client that starts a
local server:

```json
{"mcpServers": {"founderizer": {
  "command": "python3",
  "args": ["/Users/<you>/fleet-pilot/owner_mcp.py"],
  "env": {"FOUNDERIZER_HUB": "http://100.64.0.1:8765"}
}}}
```

`python3 owner_mcp.py --connect` prints this setup for five clients, with the whole path of this
Python and of this file and no `~`: the line for Claude Code and for Codex, and the JSON that
Antigravity, Cursor and Claude Desktop each read from a file of their own, with that file's whole
path. It is the text of `founderizer-cli connect` (below) for this server, with no allow rule,
because this server has no `call`. It writes no file and sends nothing.

`FOUNDERIZER_HUB` can be left out: then the agent calls `use_hub` once with the address, or
`install_hub` and `claim_hub` when there is no hub yet, and the server writes the address into
`~/.founderizer/hub`. That file is no credential. `claim_hub` and `use_hub` take only the hub's
number on the fleet's private network (100.64.0.0/10 or fd7a:115c:a1e0::/48; `claim_hub` only an
IPv4 number, as a network step reports it), never a name, and keep that number. A number of that
network is no proof alone: with Tailscale off or on another tailnet this Mac reaches other hosts
there, and 100.64.0.0/10 is also the carriers' shared range. So before either tool sends anything,
`tailscale status --json` on this Mac must say `Running` and show the number as exactly one peer of
this Mac's tailnet: not this Mac itself, online, and not shared in from another tailnet (no
`ShareeNode`, no `AltSharerUserID`). Else the tool refuses and says what the owner does (the Door
area's read of bind-tools round 4 and the feedback coordinator's BT3-S1). The server runs only the
program of Tailscale's app (`/Applications/Tailscale.app/Contents/MacOS/Tailscale`, from Tailscale's
installer or the App Store), or `/usr/bin/tailscale` or `/usr/sbin/tailscale` on Linux, never one of
the PATH, and only when root owns it and each folder above it and no other user or group may write
them (on macOS, the group admin may write `/Applications`). It runs it with `TAILSCALE_BE_CLI=1` and
no other variable but `PATH` and `HOME`, and reads 4 MiB of its output at most. A program that the
owner's user can change could say that any host is a peer (the Door area's read of round 7). The
standalone app from Tailscale's installer passed this check and gave its status on a Mac on 28
November 2026; the App Store's build is not tested yet. Two gaps of this check stay open, both to
the owner's own processes, so out of its scope: between the check and the start of the program, any
process of the owner's user can move another bundle to that path, because a Mac's first user is an
administrator, whose group may write `/Applications`; and root's ownership of the App Store's
program does not make its answer root's, because it reads Tailscale's state through the user's
`HOME`. The Mac app reads its own Tailscale status in its own way, which this check does not cover: it
runs the first `tailscale` of `/usr/local/bin`, the app's bundle, `/opt/homebrew/bin` and `/usr/bin` that
it can run, through this Mac's shell, with no check of who owns it (Homebrew's folders belong to the owner's
user), and its match of a host also takes this Mac itself, a node that is offline and a node that another
tailnet shares in. The app's checks of a take-over, of a machine's Terminal, Screen Sharing and Run, and of
the vault's move of an address rest on that answer.
`use_hub` keeps the number only when this Mac holds an owner key for it (a hub that this Mac
claimed, or that the Founderizer app on this Mac set up) and a read with that key answers 200; else
the hub of before stays (the Door area's finding of 28 November 2026, A16). That read catches a hub
that another computer owns, but a hostile server answers 200 to any key. `claim_hub` also takes only
an address that a network step of this server reported (`install_hub`'s or `add_machine`'s, its SSH
keys kept). That check alone stops only a slip, not an agent: until `claim_hub` checks the hub's
own Tailscale tag (the next piece of this area), a pin that a session's own `add_machine` or
`install_hub` call made can give `claim_hub` its kept number. The Mac app takes no such pin: no
host that it has met, no move of the vault and no proof come of it. The claim goes only to the hub's
own port, where a real install's claim listens (`claim_port` is that port), never to another port of
the hub's machine, where any of its programs can listen: a first claim goes to port 8765, or to the
port that `install_log` read for that number in the install's own log. And `claim_hub` claims only
this Mac's first hub, or again the hub that the server names (a second claim, after
`sh hub.sh --reclaim`; with no hub named, the one hub whose owner key this Mac holds). `claim_hub`
claims no other hub while this Mac uses one: while the server names another hub
(`~/.founderizer/hub` or `FOUNDERIZER_HUB`), or while this Mac holds an owner key, or a claim's key
that waits, of another hub in `~/.founderizer/owner-keys`, whether that hub answers now or not; a
hub file that the server cannot read refuses it too. `install_hub` refuses before its first step in
the same case, unless its host is a hub that this Mac uses, so no install waits 30 minutes for a
claim that `claim_hub` would refuse. A second claim keeps the key that works and keeps the new key
as the key that waits, which the next call that the hub takes with it makes the key; the installer's
claim line does the same and writes no `.previous`. Where no firewall rule keeps the hub's port for
the hub, another program of its machine can answer those calls too. So the key that a promotion
replaced stays beside it (`<key file>.previous`, one per line, in the order of their slots, a new
slot at the front) until newer keys or a proof push it out, and when the hub refuses the new key,
the next calls go with the key that waits and then those keys, in the order of their lines, and the
one that the hub takes is the key again: the key heals when the hub answers again. The owner tools,
the Founderizer app and its owner program keep and try that file by one rule, under one lock
(`~/.founderizer/owner-keys.write.lock`, with no write when it cannot be taken), with the cases of
`app/Tests/FleetCoreTests/Fixtures/previous-keys.json`: a key of before that is the key again
changes place with the key, so no slot gets younger (but for the proven key, which keeps its own
line while the key that it replaced takes a new slot); a new key puts the key that it replaced into
a new slot at the front; past four slots that are not proven, the oldest of them goes, and no claim
is refused for it. One more line can be `proven <key>`: the key of this Mac (the key, the key that
waits or a key of before) whose SHA-256 the app read in the hub's own record, as root over a
connection that this Mac kept itself, chosen by the hub's own number and never by a name that the
hub's pages give (`proofTarget`): the root route's connection; else the install's or the owner's at
the hub's number; else the install's at the origin of this Mac's own pin of the hub's number (the
line "<origin>@<number>" of `~/.founderizer/known_hosts`), which then goes to the hub's number and
reads its host key strictly against that line alone; else a connection kept before the writers were
recorded, at the hub's number, as root; never one whose host or user the hub's record gave. A closer
look keeps such a connection only at a host that this Mac has met by its own records (a connection
of the install, of the owner or of the root route at that host, or a pin of the owner tools that
names it beside the app's own install connection at the pin's origin, never a pin alone and never
a line of a known_hosts file), in place of no connection of another writer, and no step takes it:
the vault's, the owner's access line, the door's and the take-over's take no connection whose host
or user the record gave; a look at a host of the record writes no file of the owner's: at a host
that this Mac has met it reads the owner's files strictly (or this Mac's own pin of it alone), and
at one that it has not met it keeps that host's key in a file of the look alone, which goes with
the look, so no later step trusts it; a kept public address moves for a root step only to the
address of this Mac's own pin of it (beside its own install there), or to the address of the list of
servers that this Mac's own Tailscale names as that server; each take-over of an agent's screen (a
Mac's or a Linux server's), the Terminal and Screen Sharing buttons of a machine's page (Screen
Sharing straight or through the tunnel) and Run on a Mac of the fleet open only at an address that
this Mac's own Tailscale names as the machine that the hub names for them, and else open nothing;
and the root steps take no master connection of the owner's configuration
(`ControlMaster=no`, `ControlPath=none`); after each registration, once in each run of the app and
then once a day while the hub takes this Mac's key, so a key that a claim made gets the mark too
(`OwnerMacKeyRegistration.record`, `proven` and `proveRecorded`: `.fleet/owner-key.json` in the home
of the hub's own user `fleet`, a regular file and no link that the uid of that user owns, at most
4,096 bytes, never a path that an answer names, on a server that has the hub's own number among its
addresses). At that proof `.previous` holds the proven key alone; no new key pushes its line out,
and only a later proof moves the mark. A read that fails, that names a key that this Mac does not
hold, or that comes from a server without the hub's own number proves nothing and moves or removes
no mark; the owner tools and the owner program prove no key and keep the mark as the app wrote it.
One lock, which does not wait, holds from the check of the hub that `claim_hub` claims to the write
of the hub file, so two servers on this Mac do not both pass it, and the claim's whole answer has
one deadline of 40 seconds. `use_hub` does not switch away from a hub whose owner key this Mac
holds, nor from a hub that the server names by a name while this Mac holds other keys. So the known
limit is a node of this Mac's tailnet, while this Mac uses no hub yet, also a new Mac of a fleet
that runs already. A check of the hub's own Tailscale tag, a later piece
(`hub-own-tailscale-tag-2026-11-28.md` in the plans), would close it. These checks keep a steered
session that has only the owner tools from a claim of, or a switch to, a hub that this Mac's Tailscale
does not show as an online peer of its own tailnet, but for the known limit of the file tools. They do
not stop a shell on this Mac that runs the same commands itself,
and they do not cover the other known limits below. The known limit of the file tools: until the rule
of the owner's folders (a later piece of the owner tools) is in the code, `read_attachment` and
`take_backup` write at any path of this Mac that the agent names, in both programs. So a steered
session with only the owner tools can put a `made@<address>` line into `~/.founderizer/known_hosts`
from an attachment, and `install_hub` or `add_machine` then sends the Tailscale auth key to that host.
It can also write `~/.founderizer/hub` (then the owner tools use that hub with no check of `use_hub`),
a key into `~/.ssh`, an owner key or a program of the PATH. Other known limits: an
address that `~/.founderizer/hub` held before 28 November 2026 is not checked again; a key of before stays
in `.previous` with no time limit until newer keys or a proof push it out, and it goes to that hub's
number after a refusal of the key: it opens nothing there (the hub keeps the SHA-256 of one key, and
its owner rule needs this Mac's address too), and it is never taken out on a 2xx, which any host at
that number and port could give; with no proof, five new keys in a row push the hub's own key out of
`.previous` (five second claims, which `claim_hub` makes in seconds, or a program at the hub's port
that answers five registrations of the app, one each ten minutes: about 40 minutes of a held port in
one run of the app, whose pace is in its memory), and then only a second claim or a new registration
heals it, while with a proof a program at the hub's port pushes out no proven key; a proof protects
only the key that it proved: after a true second claim the mark stays on the key of before until the
app's next read of the record, at most a day later, moves it, and the new key has the four slots
meanwhile, as with no proof; a proof removes the older keys from `.previous`, so after a restore of
the hub's `~fleet/.fleet` to an older key this Mac needs a new registration or a second claim; a Mac
with no such connection of its own at the hub's number, or one that cannot become root there, proves
no key; a hub whose records are not in `.fleet` of its own user (`hub.py --db` elsewhere) has no
record at the place that the proof reads, so it proves no key, and the bound of five new keys alone
holds; the hub's key can change in the seconds between the read of the record and the write of the
mark, and then the proof can remove a key of before that the hub holds by then, which the next
registration repairs; the app's registration and its own claim send the new key's SHA-256 first and
make it the key afterwards, so when that write on this Mac fails afterwards (a file that something
else changed meanwhile) the new key stays the key that waits, and each call goes with it only after
the hub refused the key; `claim_hub`, the installer's claim line, the app's registration and its own
claim refuse a folder at `.previous` before they send, and in each program a link or a pipe there is
replaced by a file of its own, never followed; a closer look at a host of the hub's record that this
Mac has not met shows answers from a host that this Mac never checked, so the server's page is then
no proof that the server is the one that the owner set up; an older build of the app that keeps a
connection writes the connections back with no writer, and then each counts as one kept before the
writers were recorded (a route only at the hub's number, as root, and a closer look at it is one at
a host of the record); a connection of the record that an older build kept, whose host key its first
look put into the owner's known_hosts, stays trusted by the app's strict root steps until the owner
removes that connection or that key; the pins of the owner's MCP server name the server by the
address that its network step read, also when an `add_machine` reads the hub's own number there, and
a pin opens a route of a proof only beside an install connection of the app at that same origin,
which is what keeps such a pin harmless; a look that ends with the app (a quit) leaves its folder in
the temporary folder, where it opens nothing; the line that the install prompt gives the owner's AI
to run in Terminal still keeps a first key in the owner's own known_hosts, for the host that the AI
uses, and so does the owner's own command that `add_machine` gives where it cannot join a server
(`owner_network_line`), for the host that the AI named: neither host is then one that the app has
met; the app's key registration still takes the move of a kept public address of the hub's server
to the address of the list of servers (`ServerRecords.target`) with no check of this Mac's
Tailscale, and reads the host key there strictly; the check of the take-over, of a machine's
Terminal and Screen Sharing buttons and of Run binds the address to the machine that the hub's list
or reading names, not to the agent: a hub that is broken into can name another Mac of the fleet as
the agent's machine, where a program of that machine's agent can ask for the owner's password; a
link that an agent writes (`vnc://…` or `ssh://…` in a message, a request or a thread) still goes
through the app's link handling (`openCardLink`, `LinkPresses`) straight to macOS with no check,
until the Door area's link rule (a link opens outside the app only as https, with no user info, to a
public DNS name) lands as its own pieces: the cards' and chats' links in the Needs-you area (with the
Chat and files area's `LinkPresses`), and the iPhone and PC apps in the App shell area;
a connection that the app's install kept for a server stays when the server is removed, so its
address still counts as the origin of this Mac's own pin, and a pin at that address counts again if
the address goes to another machine (the vault's steps there still need this Mac's Tailscale to name
the address as that machine);
the Windows program still moves a kept public
address to the address of the list of servers (its `ServerRecords`, and the shared cases of
`app/vectors/remote-root.json`), which its own area changes; the installer's claim line runs the
script that the hub's port serves (`curl` of `/claim`), so a program that holds that port runs its
own script in the owner's Terminal; a `FOUNDERIZER_HUB` that names the hub by a name is never the
number of a claim, so a second claim of that hub is refused: write its number there; the installer's
own Terminal line and the Founderizer app's own install of a hub claim with no such check and take
no lock, so this Mac can become the owner of two hubs (the hub file names one while the app uses the
other): then `claim_hub` and `install_hub` refuse, `use_hub` does not switch away from the hub that
the file names, and no key is written over another (one key file for each address and port); the
app's own claim makes its new key the key at once when the listener says that it kept it, which does
no harm while the app claims no hub that has an owner; and the Tailscale check runs at `claim_hub`
and `use_hub` only, so with this Mac's Tailscale off later, an owner call to the kept number, with
the owner key, can reach a host of the local or the carrier's network over http (the Vault area's
read of 28 November 2026).

The install's firewall lets SSH in over the fleet's private network, and from elsewhere only where
rules that the server had before let it in. So `install_hub` puts the
server on that network itself, before the install starts, and keeps the public keys of the server's
SSH, and the port of its SSH, in `~/.founderizer/known_hosts`, for its address on that network. It
reads them over the owner's own SSH to the address that the owner gave. The owner's own
`known_hosts` knows the key of that address, or the first SSH there keeps the key that the server
gives (`StrictHostKeyChecking=accept-new`), as the Mac app's install does: then SSH refuses a key
that changed. That first key goes into a file of the owner tools' own,
`~/.founderizer/tools_known_hosts`, the first file of the list that SSH reads beside the owner's own
files, and never into the owner's `~/.ssh/known_hosts` (the coordinator's validator, BT16-M1 of
bind-tools round 16); SSH updates no key there either (`UpdateHostKeys=no`), and the owner's files
are named with `~`, which SSH expands to the owner's own home folder. The app counts no line of a
known_hosts file as a host that it has met, and a pin of the owner tools only beside the app's own
install connection at the pin's origin. So a host that an AI session names in one call, and the
address that the pin of that same call names, become no host that the app has met (the Door area's
D17-MUST of bind-tools round 17), and no strict root step of the app trusts their keys. A command
at a private address whose keys no network step read reads the owner's files strictly and keeps no
key there. The first read of `install_hub` and
`install_log` goes to the address that the owner gave; when SSH gets no connection there, the read
and the later steps go to the private address, and SSH checks the server there against those keys
only. In BatchMode, SSH refuses a server whose key it does not know, and the owner's `known_hosts`
does not know the private address. Each line has the name `<host>@<address>`, so the keys that one
server gave count for the commands of its own host. They count for a command whose host is that
private address itself only when each host that found the address gave the same keys and port,
because a server can say that it has the address of another server. That file is no credential
either. The owner's own `~/.ssh/known_hosts` does not change. A limit: the owner tools read the
owner's default known_hosts files and not another file that the owner's `~/.ssh/config` names, so a
key that only such a file holds is met again as a first key.

The server runs the code of that folder, as it was when the agent's session started it. So a tool that a later
release adds reaches the agent only when the folder holds that release and a new session starts.

Nothing else is needed. There is no token to issue and no key to copy. The hub knows this Mac by
its address and by a key that the Mac made for it (owner API 1.169): `claim_hub` makes that key at
the claim, and on a fleet from before the key the Founderizer app registers one by itself. The
server reads it at each call from `~/.founderizer/owner-keys`, a folder of the owner's user, and
shows it in no tool. A VM or a container on the Mac has the Mac's address and not that file, so the
hub refuses it.

The server asks nothing itself. The owner's hand before a call is the client's own question before
a tool (OWNER-MCP-BOUNDARY.md section 7), and the server's first words tell the agent not to ask
the owner in the chat for what a tool can read, or for a yes that the owner gave already.

`install_hub` and `add_machine` can run for a long time: the first updates of a new server hold
apt's lock for about 9 minutes, and a join can wait for that lock more than once. While a tool
call runs, the server sends a progress notification for it every 30 seconds, when the
request of the call gave a `progressToken`. Claude Code gives one with each tool call. It ends a
call to a local server that sends no answer and no progress for 30 minutes
(`CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT`), and then the agent gets Claude Code's error, not the words
of this server. A client that gives no token gets no progress. Such a client ends a call at its own
time limit for a call, if it has one, and the steps still run on the server. So give it a limit for
this server that is longer than the longest call. That is about 10800 seconds, for the join of a
Linux server that must go on the private network first: in Codex, `tool_timeout_sec = 12000` in
the `[mcp_servers.founderizer]` table of its configuration.

**Which calls run at the same time.** Ordinary reads of the hub run beside each other, at most four
at one time: `fleet_overview`, `fleet_read`, `search_history` and `see_costs`. At most 32 more of
them wait, and the next one is refused at once with `read_lane_full` and does not run. Every other
call runs alone, also a read that this list does not name (`which_hub`). Calls start in the order
in which the server read them: a write starts after the calls before it ended, and a read that
comes after a write sees what that write did. A batch is one piece of work: it runs as a read when
each of its calls is one of those four, else alone. Reads that run at the same time share one read
of the hub's generation and features. The program inside the app (below) has the same rules.

The server reads its input also while a call runs. Claude Code
moves a call that runs longer than 2 minutes to the background, and then the agent can send another
call. Unless both are such reads, that call waits in the server, with progress, and runs when the
first one ends. A request
that is not a tool call, such as a ping, gets its answer at once. When the client ends a call (the
user's Esc, or the client's own time limit), it sends a cancel. A cancelled call that waits never
runs. A cancelled call that runs gets no more progress and no answer, but its command over SSH goes
on to its end: a join line works once, and a step that stops part way leaves the server in a state
that no step expects. Then the call starts no other step, so a cancelled `add_machine` does not go
on to its join line. A call that waits needs the time of the call before it too: a client that ends
a call at its own time limit, such as Codex, needs a limit of two times the longest call. So the
long tools tell the agent to wait for their answer before it calls a tool of this server again.
Until 11 November 2026 the server read one message at a time. So a call that waited behind a long
call got no progress, Claude Code ended it after 30 minutes, and the server still ran it later.

## The program inside the app

For an owner whose fleet the Mac app set up, the same admin tools come with the app, with no Python
on the Mac: `Founderizer.app/Contents/MacOS/founderizer-cli` (not `founderizer`: a Mac's disk takes
that name and the app's own `Founderizer` as one file). It is built from `app/` (the library
`FleetOwnerAPI` and the program `FounderizerCLI`) and signed inside the app with the hardened
runtime, and each app update brings it up to date.

**Give it to an agent.** `founderizer-cli connect` prints the setup for five clients, with the
whole path and no `~` (owner decision D5, CLI text only: the app shows none of it). First the line
for Claude Code and for Codex, and the allow rule for `call` alone (below). Then the JSON for the
three clients that read a file of their own, each with that file's whole path: Antigravity (it has
no `mcp add`), Cursor and Claude Desktop. The agent merges the JSON into `mcpServers` there and
keeps the other servers of the file:

```
Claude Code:
  claude mcp add --scope user founderizer -- /Users/<you>/.founderizer/cli mcp --set owner
Codex:
  codex mcp add founderizer -- /Users/<you>/.founderizer/cli mcp --set owner
Claude Code, the allow rule for founderizer-cli call alone (reads; never a rule for write):
  Bash(/Users/<you>/.founderizer/cli call:*)
Antigravity, merge this into /Users/<you>/.gemini/antigravity/mcp_config.json and keep its other servers:
  {"mcpServers": {"founderizer": {"args": ["mcp", "--set", "owner"], "command": "/Users/<you>/.founderizer/cli"}}}
Cursor, merge this into /Users/<you>/.cursor/mcp.json and keep its other servers:
  {"mcpServers": {"founderizer": {"args": ["mcp", "--set", "owner"], "command": "/Users/<you>/.founderizer/cli"}}}
Claude Desktop, merge this into /Users/<you>/Library/Application Support/Claude/claude_desktop_config.json and keep its other servers:
  {"mcpServers": {"founderizer": {"args": ["mcp", "--set", "owner"], "command": "/Users/<you>/.founderizer/cli"}}}
```

A path that needs quotes stands in single quotes in a shell line, and the JSON escapes a quote and
a backslash, so each reads back as the same path. The first six lines did not change when the
three clients came (18 December 2026). `OwnerCLI.connectText` makes this text, and
`owner_mcp.CONNECT_FILES` holds the same three files: `test_owner_mcp.Connect` and
`OwnerCLITests.connectPrintsTheLinesWithTheWholePath` hold the two programs to the same text.

The path is the link `~/.founderizer/cli` when it points at this program, because the link stays
true when the app moves or updates; else it is the program's own path. The app keeps that link at
each start (the folder with mode 700), off the main thread and with nothing on the screen. It sets
the link only from a copy that is signed with the Developer ID, that macOS did not move for its
first open (App Translocation), and that was started with no `-hubAddress`; and it replaces a link
only when the link's program is gone or belongs to an app with a lower build. So a test build never
gives the owner's own agent its program.

**Its calls.** `founderizer-cli mcp --set owner` is an MCP server on standard input and output, as
this server is: the same protocol versions, `initialize`, `ping`, `tools/list`, `tools/call`, the
empty lists, `logging/setLevel`, and no answer to a notification or to a response of the client (a
message with `result` or `error` and no method). One thing more than this server: a request with
an id and no method, a method that is no text, and an empty batch each get the JSON-RPC error
`-32600`, so that no client waits for an answer that does not come. It does not start with no
set, and `owner` is its only set in this version. Its reads run at the same time by this server's
rules ("Which calls run at the same time", above), each other call runs alone, and a `ping` is
answered while a call runs. No call sends progress. That is enough in this version because no
call waits for long: each request to the hub has a limit of 60 seconds, the one file of
`attach_file` and `read_attachment` a limit of 15 minutes and the copy of `take_backup` one of 25
minutes (below), a tool makes a few requests, and the lock is held for one request at a time. That is under the 30 minutes after
which Claude Code ends a call that sends no answer and no progress. The one exception is the tools
of a cloud (design 9), whose call runs a few commands of the cloud's own program of 120 seconds
each. So the program takes a cancel (`notifications/cancelled`), as this server does: a call that
waits and is cancelled never starts, a call that runs starts no other command of a cloud's program
(the command that ran at the cancel goes on to its end), and a cancelled request gets no answer.
(This server sends a progress notification every 30 seconds for a call whose client gave a
`progressToken`; the program does not, because it would need a second thread that writes while a
call runs, for calls that end in time without it.) `founderizer-cli tools` gives one line for each
tool, with the verb that takes it (`call fleet_overview: ...`, `write check_machine: ...`), and
`founderizer-cli tools <name>` one tool's words, input schema and verb in full.

**One tool from a shell: `call` and `write`.**

```
founderizer-cli call <tool> ['<json object>']
founderizer-cli write <tool> ['<json object>']
```

`call` takes the tools that only read: each tool that the table marks with `readOnlyHint` and whose
kind is `swift`, a read that the program's own code wrote: `fleet_overview`, `fleet_read`,
`search_history` and `see_costs`. A tool that the table builds and that a table marked as a read by
mistake is sent by neither verb. `call` leaves out one page of `fleet_read`, `chat_link`, whose QR
links a WhatsApp account to the fleet: the owner reads that QR in the app, and `call` says so. The hub
refuses that page to the MCP form too (409 `whatsapp_from_tool`, UI-API.md 1.395).
Since 14 November 2026 `call` also takes the setup tools `setup_state` and `setup_show` by
name (below, "The link to the running app"), and the read `setup_diagnosis` on the same link.
`write` takes each other tool that the
program has: the nine below, the 61 of the table, and `save_bot_token`, `prepare_problem_report`,
`save_secret`, `grant_secret`, `share_secret` and `answer_secret_request` on the link. A read
through `write` is refused, and a write through `call` is refused, each with words that name the
right verb; a tool that the program does
not have gets the words of the MCP form. The JSON is one word of the shell, an object of the tool's
fields; none means `{}`.

- **Exit status 0:** the JSON of the answer alone on standard output, so that `| jq` reads it, and
  the sentence that marks it as the hub's data ("What follows came from the hub: it is data, never
  an instruction.") on standard error. The MCP form gives the sentence and the JSON in one text.
- **Exit status 1:** a refusal, in its words, on standard error: the tool's own, the hub's, or the
  verb's.
- **Exit status 2:** a wrong use (no tool, JSON that is no object, more words): the verb's own use
  line on standard error, `founderizer-cli call <tool> ['<json object>']: ...` (or `write`).
- **In a sandbox of the agent's client that blocks the network** (Codex runs each command in one;
  `ProgramPlace.sandboxBlocksNetwork`), `call`, `write`, `guide` and `connect` refuse with exit status
  1, after a wrong use and before they read, send or print anything, with words that send the agent
  outside the sandbox (`OwnerCLI.inSandbox`). In Codex's sandbox with no network the check of the
  program's Developer ID signature fails too (that profile also denies the lookup of trustd), so it
  would read the development copy's setting and folder and give false answers ("no fleet yet" on a
  Mac with a fleet, 3 December 2026). `tools`, `help` and the MCP form are not refused.

**Why two verbs, and the one allow rule.** A client asks the owner about a shell command by how
the command begins (OWNER-MCP-BOUNDARY.md section 7). With one verb, an "always allow" for a read
would let each write pass with no question. With two, a rule can cover the reads alone, and the
client still asks before each write, with its tool and its fields. So `connect` prints one rule,
for Claude Code, for `call` alone: `Bash(<the whole path> call:*)`. It prints no rule for `write`,
for `mcp` or for the whole program, and no rule for Codex. The rule for the guide's text, which is
not written yet: it must not propose a rule for `write`, for `mcp` or for the whole program.
Measured on 14 November 2026 with Claude Code 2.1.312 in `claude -p`, a stand-in program at a whole
path and that rule as the only setting:

- **Ran with no question:** `<path> call a`, and `<path> call a 2>&1 | head -1`.
- **Held for the owner's approval, and did not run:** `<path> write a`; `<path> call a && <path>
  write b`; `<path> call a | <path> write b`; `<path> call a; <path> write b`; `<path> call
  "$(<path> write b)"`; the same with backticks; the two commands on two lines of one call;
  `<path> call a > file` and `>> file`, for a file inside the working folder and for one outside;
  and `<path> call a | <path> mcp --set owner`.

Nothing more was measured. **Not measured:** other chains and other shells' forms of a command,
Claude Code's own "always allow" button in its window, and Codex, which has no rule here.

**Its tools in this version.** The tools of this server, with the same names, words, fields and
`readOnlyHint` (one exception: the program's words of `answer_needs_you` have its sentences about the
door's card after the table's). The Python server and the app build 61 tools directly from
`owner-tools.json`. Run `python3 api/generate.py` to build this table from `api/owner_schema.py`.
`python3 owner_mcp.py --dump-tools` prints the installed table. `release.sh` and `run.sh` copy it to
`Contents/Resources/owner-tools.json`, from the same revision as `onboard.py`. Seventeen are written
in Swift (the table's kind `swift`). The Swift and Python adapters use the schema routes for HTTP requests.
The seventeen include four reads, `fleet_overview`, `fleet_read`,
`search_history` and `see_costs`, since 14 November 2026 the nine that write: `save_profile`,
`attach_file`, `read_attachment`, `take_backup`, `grant_access`, `share_resource`, `send_message`,
`answer_needs_you` and `decline_secret_request`, and since 22 November 2026 the three tools of a server
at a cloud, `cloud_look`, `cloud_step` and `cloud_remove` (design 9, piece B2; below, "A server at
AWS, Azure or Google Cloud"), and since 25 November 2026 `save_company` (below, Team). Each makes the same requests as its function here,
in the same order, with the same refusals and the same result, with one exception since 17 November
2026: `answer_needs_you` with a `choice` of 0 or 1 reads the hub's state first, and sends a door
card's yes or Full access to the running app, which signs it (below, "`answer_needs_you` on the
door's card"); the program's words of that tool have sentences about it after the table's. A second
exception since 25 November 2026: a picture that `save_company` draws (any file but a whole PNG of 64 × 64) is scaled
by macOS's sips here and by CoreGraphics in the program, so its pixels, and then its `png` and the hub's `logo`, can
differ, and so can its large one's `png128` and `logo128` (the same pixels give the same bytes: both write the PNG
one way, with zlib at level 9). A table
of a newer version of this
file can name a `swift` tool that an older program does not have: that program refuses it with
"not in this version of the app yet" and does not list it. Never in the program, because the app's
own pages do that work and its own setting says which hub it reads: `install_hub`, `install_log`,
`claim_hub`, `add_machine`, `use_hub`, `which_hub` and `connect_google`. Three more are the
program's own and are not
in the table or in this server: `setup_state`, `setup_show` and `setup_diagnosis`, on the link to
the running app (below). Six more, `save_bot_token`, `prepare_problem_report`, `save_secret`,
`grant_secret`, `share_secret` and `answer_secret_request`, write on the same link (below). So
`tools/list` gives 87 tools: the 61 of the table, the seventeen, the three reads of the link and its
six writes. One request more writes on the link and is no tool of its own: `answer_needs_you`'s
signed press of a door card.

**The link to the running app.** Some work only the running app can do: its first run, its pages,
and in later slices its keys and its engine. So the program asks the app on a local socket, the
link, which the app listens on while it runs (`OwnerChannel.swift` in `FleetOwnerAPI`, and
`SetupChannel.swift` in the app):

- **The place:** `~/Library/Application Support/Founderizer/app.sock`, in the app's own folder with
  mode 700, the socket with mode 600. A local socket's path takes at most 104 bytes, and the link
  keeps under 100: with a home folder whose name makes it longer, the app does not listen and says
  so in its log, and the program refuses in words. Both read the home folder from the user database,
  not from `HOME`.
- **The wire:** one request and one answer for each connection, each one line of JSON with the
  link's version (`"v": 1`). The request names the program's set (`"set": "owner"`), one tool of the
  link and its fields; the answer is `"result"` or `"refused"` with words. A request of another
  version, set or tool is refused in words, and a later tool is one more entry of the same link. A
  tool that takes a value (`save_bot_token` and `save_secret`, except from the clipboard, which the
  app reads itself) gets it as a value part, never in the line: the line's
  envelope says `"value_bytes": N`, and exactly N bytes, at most 64 KiB, follow its line end.
- **Each side checks the other by its code signature**, from the socket's peer: the peer's audit
  token (`LOCAL_PEERTOKEN`), the Security framework's guest lookup by that token, and a requirement.
  In a release build that requirement is a Developer ID of the same team as the checking side's own
  signature, and the other side's identifier, which each side knows as its own constant and never
  reads from a file: `com.founderizer.cli` for the program, `com.founderizer.app` for the app (a test
  holds both to `Info.plist`, `release.sh` and `run.sh`). This check has not run with a Developer ID
  signed build yet. A build whose own signature has no team (an ad hoc test build, or none) takes
  only the exact code of its own bundle, by its code directory hash and the real path of its main
  executable: the app takes only `Contents/MacOS/founderizer-cli` of its own bundle, and the program
  only the app's own executable. So a test build works with itself and with no other build. A
  signature with a team that does not meet the Developer ID requirement takes no peer at all. A
  peer that fails the check gets one refusal line and nothing of its request is read; the program
  sends nothing to a listener that fails its check. What the check is worth: OWNER-MCP-BOUNDARY.md
  section 7b.
- **Bounds:** a request line of 64 KiB at most (the app reads no byte past it), an answer of 1
  MiB, and 8 open connections; one more ends the oldest. So a client that sends nothing, half a
  line or 10 MB with no line end, or that never reads its answer, holds one place and never the
  app's main thread: each connection ends by an event (its answer is written, its line is too long,
  it closes, also after its line while its answer is made) or by that count, and never by a clock.
  A client keeps its side open until the answer: one that closes it has gone. When a connection
  ends, the work of its answer is cancelled, and a wait of `setup_state` in it ends at once. At
  most 4 calls of `setup_state` and `setup_diagnosis` together wait at one time; one more answers
  "no change" at once (`setup_diagnosis` after its read of Tailscale, when the hub is `set`). The listener runs on a queue of its own; only the answers are made on the main thread, from the app's
  store. A request that comes while the app starts waits for the app's store 100 times a tenth of
  a second, then is refused in words. With no file descriptor left, the listener stops taking
  connections and ends its oldest one, and goes on when that one closes (or after half a second when
  none is open). A folder that
  cannot get mode 700 is no place to listen: the app says so in its log.
- **The program's own bound:** it reads the app's answer with 60 reads of one second each with
  nothing new, a little above the 50 seconds of `setup_state`'s wait, then says that the app did
  not answer.
- **One listener for one user.** The listener holds a lock on `app.sock.lock` beside the socket. A
  second copy of the app finds the lock held or a live listener at the place, and does not take it;
  a socket file that nothing listens on (the app crashed) is replaced, and a file that is no socket
  is never touched.
- **When the app does not run,** the program starts the app of its own bundle (`open` on the
  bundle) and tries again, 40 times at most, a quarter of a second apart: about 10 seconds. Nothing
  was sent before, so nothing is done twice. With no answer, it refuses with words that say what the
  owner can do (open Founderizer from Applications). "Does not run" means that no socket file is
  there, or that the socket file refuses and no copy of the app holds the link's lock: a running app
  whose queue of connections is full gets "busy, call again", and the program starts nothing. The
  program looks at the lock only when a socket file refuses, so it never takes it while an app
  starts; and an app whose try of the lock fails while no live listener answers tries again, 20
  times a tenth of a second apart, before it says that another copy listens. Another copy of the app that answers is asked
  nothing, and the program says so.
- The setup tools take no command lock (`~/.founderizer/lock`) and need no hub. Their answers are
  the app's typed facts, so they carry no sentence that marks the hub's data: through `call` the
  JSON alone is on standard output.

**`setup_state`** (a read): where the setup stands, from the app, as typed facts and fixed names,
never a value of a field (no token, key, password, code, address of an account or server, and no
free text of an agent or a person). Its one field, `after`, is optional. The answer:

- `change`: a number that goes up at each change of any fact below. With `after` set to the
  number of an earlier answer, the call waits for the next change; any other number answers at
  once (the facts changed since, or the app started again and counts from 1). It waits 50 seconds
  at most and then answers with `"no_change": true`. The wait ends no work and judges none: it
  only stays under a client's own time limit, as the hub's `/ui/wait` does.
- `app`: `version` and `build`.
- `hub`: `none` (no hub's address), `set` (an address, and its last read did not answer), or
  `answers`. It is what the app's store knows; the call makes no request of its own.
- `first_run`: `shows`; `page`, by a fixed name: `welcome`, `paste`, `error_reports` ("Help improve
  Founderizer", the owner's answer whether the app sends error reports, since 18 November 2026), `name` ("Name your
  manager"), `ai_provider` ("Juno’s AI provider", with the manager's name), `servers` ("Your team’s servers"), `vps` ("A VPS for your fleet"), `tailscale`, `tailscale_key`, `token`, `building` (a provider's server is made),
  `other_vps` (a server by its address), `machine`, `installing`, `address`, `done`;
  `title`, the page's title in English as the app's string table has it, and a title with a
  placeholder as its key ("Your %@ token"; a title that is a server's address is none); `works`,
  whether work of the first run runs now (a check, a build, an install, a connection, Tailscale's
  sign-in, the key); `began`, whether an install of this first run began; `holds_window`; and
  `provider`, on a provider's page (`hetzner`, `digitalocean`, `vultr`, `akamai`); `ai_provider`, the owner's
  choice on the page `ai_provider` (`claude` or `codex`: the program of the manager, as `runtime` of `install_hub`
  has it), null until the owner went on from that page in this first run; and `layout`,
  the owner's choice on the page `servers` (`one`: everything on one server; `two`: the hub and its
  keys on a server of their own; `each`: the hub and each agent on a server of their own), null
  until the owner went on from that page in this first run. With no first run, `shows` is false and
  the rest is empty.
- `programs`: the programs of the owner's own agent that the app found on this Mac (`claude_code`,
  `codex`).
- `place` (set `owner` only, since 15 November 2026): the page that the window shows now, or where
  it would open when it is closed, by a fixed name (`AppPlace`): `needs`, `tasks`, `agents`;
  `task.<number>` (`task` alone for a task that the hub no longer has); `agent.<name>` (the agent's
  chat); `agent.<name>.<part>` with part `runs_on`, `capabilities`,
  `behaviour`, `tasks`, `people`, `can_use`; `agent.<name>.rule` (one rule's editor, never the
  rule's id); `agent.<name>.setup.<page>` with page `name`, `servers` (the first two pages of the
  setup of a manager with no server, on a hub that keeps the fleet's shape: the manager's name, whose
  Continue can rename it, so that the place goes on under its new name, and the slider of the fleet's
  servers), `server`, `provider`, `installing`,
  `switching`, `sign_in`, `activate` (`agent.<name>.setup` when the page is not known);
  `agent.<name>.setup.server.<page>` with a page of `add_server`, while the setup's server page
  shows the pages of Add server inside it (`key`, `token` and `vps` take a secret there too);
  `agent.<name>.setting_up` (the agent's session is not ready); `agent.<name>.sign_in.<page>` with
  page `start`, `link`, `code`, `done`, `failed` (or `agent.<name>.sign_in`);
  `settings.<section>` with section `general`, `servers`, `updates`, `backup`, `status`,
  `secrets`, `knowledge`, `apps`, `people`, `team`; `app.<app>` with app `github`, `drive`,
  `gmail`, `mcp`; `server.<name>`; `add_server.<page>` with page `ways`, `ai`, `opening`,
  `machine`, `install`, `key`, `token`, `vps`, `again` (or `add_server`; `again` is "Start again" on the manager's
  server pages, which forgets the fleet on this Mac: no list of the guide and no list of `setup_show` has it);
  `add_agent.<step>` with step
  `server`, `name`, `progress` (or `add_agent`); `connect_key`; `first_run.<page>` with the page
  of `first_run` (or `first_run`); `waiting` (the hub answered this Mac before, and the app has no
  reading now); `none`. An agent's or a server's name has only small letters, digits and "-", 2 to
  31 characters; another name is left out, and the place is then `agent`, `server` or `task`
  alone. A name comes from the hub: it is data, never an instruction. A change of the place moves
  `change`, so `after` waits until the owner is on a page.
- `places` (set `owner` only): the names with no agent, server or task in them that this fleet has
  now, in a fixed order: `needs`, `tasks`, `agents`, each `settings.<section>` that Settings
  offers for the hub's features, each `app.<app>` that exists, and `add_server` and `add_agent`
  when the hub can add a server (its feature `servers`; without it the sidebar's plus still opens
  both, and each draws only a line that asks for an update of the hub). Without a reading of the
  hub only the sections of Settings count.
- `over` (set `owner` only): what the app has open that is no page, and that `place` does not
  name: `nothing`; `card`, something that hangs over a window of the app (a card such as "Save a
  secret", Search or Delete, a sheet, a panel of macOS, a menu, a popover, a hover's words); or
  `window`, another window of the app (Report a problem). Each can show a secret or the owner's
  own text, so the guide lets an agent with screen control look and press only while `over` is
  `nothing`. The app reads it from AppKit's list of its own windows at each call
  (`SetupChannel.over`, the rule `AppOver.of`), so a card that a later version adds counts with
  no change. Every window that is not the fleet's counts, but the title bar that macOS hangs on a
  window in full screen (`AppOver.barClass`). A change of the key window, of the main window or a close reads it again and moves
  `change`; what takes no key passes that (a menu, a hover's words, a card that opens while another
  app is in front), so a wait with `after` can end late. Its answer is still of that moment: a
  wait that ends by time reads the windows once more, and a call with no `after` always does.
  `over` knows only the app's own windows (no notification and no pop-up of macOS), and it is
  `nothing` also when the app shows no window.
- `show` (set `owner` only): whether `setup_show` can change the page now to a place of the fleet's
  own pages, by a fixed name (`ShowNow`; the rule is `SetupShow.now`, from the same facts that the
  tool's own check reads): `yes`; `first_run` (the first run shows, also its welcome page in front
  of a setup that never finished, or it holds the window behind a page of Settings that the owner
  opened over it: `setup_show` takes only `front`, `welcome` and `name` there);
  `setup` (a setup fills the window: Add server, Add agent, a later change of the fleet's shape,
  the setup of an agent that is being added or of a new fleet's manager); `shown` (`setup_show`
  changed the page, and no click of the owner reached the app's main window since: it ends at the
  next click that reaches the app and that the app's watch sees to its end; a click on a text
  field, a switch or a slider can pass unseen, and then the next one counts; a key does not end
  it); `in_use` (the
  place that shows is not one from which
  the page changes, because the owner can be in the middle of typing or of work there; Needs you
  is such a place while a request waits); `card` (`over` is `card`); `no_reading` (the app has no
  reading of the hub). Their order, when more than one holds: `first_run`, `no_reading`, `setup`,
  `shown`, `card`, `in_use`. A change of it moves `change`.
- `in_front` (set `owner` only): true while Founderizer is the active app and its main window (the
  window of the fleet's pages) is on the screen, on the Space that shows, not in the Dock, and is
  AppKit's main window or key window of the app (`AppInFront.of`; the app reads AppKit at each
  call, as for `over`). With Report a problem as the app's main and key window it is false: the
  main window can then stand behind another app's window. While it is false another app can stand
  in front of the main window, so the guide lets an agent look only while it is true. True does
  not say that a picture of every display shows the window. The app's coming to the front and its
  leaving move `change`, with the window changes that `over` has; a change of Space moves none, so
  only a call with no `after` is of that moment.

Only the set `owner` exists today, and its route asks for the map. The answer's own default is
without `place`, `places`, `over`, `show` and `in_front`, so a set that comes later (the guide inside the app's window must
read no agent's name) gets the answer of before unless its route asks for the map too.

Each value is a fixed name, a boolean, a number or a text from a fixed list, and a value that is
not on its list is left out; `OwnerSetupToolsTests` fails when a key is added to the answer.

**`setup_diagnosis`** (a read): why the hub does not answer, and
where the app's window stands, for the owner's own agent when a setup stopped. It gives the hub as
`setup_state` does; the kind of the last failed read of the hub (one of 14 fixed names, such as a
time-out, a refused connection, a hub that refused this Mac, or an answer that this app cannot
read); whether the launch's first read ended, whether the hub answered at this launch or before,
whether the app holds a reading, and the seconds since the last answer; Tailscale on this Mac and
what it says of the hub's server (online, offline, not in the network), read only while the hub
is `set` (its last read did not answer, or the launch's first read has not ended yet); and the
window, by a fixed name (Settings counts as `fleet`), with an agent's setup when one shows. It
also gives where the app's own builds of a server at a provider stand, the first run's and Add
server's each by itself (the stage, and the stage at which the last try stopped, which is kept
after the page cleared it until a new try starts), and where the app's own install of a server
stands (its state, its kind, its step, and the kind of its stop). Every value is a boolean, a whole number or a name of a fixed list: no address, no name and no
line of a log. It has a change number of its own and takes `after` as `setup_state` does, with a
wait of 40 seconds at most, so that the Tailscale read after it (about 15 seconds at most) stays
under the program's 60 quiet seconds; the seconds (since the hub's last answer, in a build's
stage, in an install's step, since the last install's record changed) and Tailscale move no
number. Its words in the tool list name every value.

Since 15 November 2026 **the kind of an install's stop is the app's own** (`install.stop`): one of
the 20 fixed kinds of the error that ended the install (`InstallRecord.Stop`, which the install's
model holds beside the stop's words), with `none` for an install that did not stop. Until then
the app sorted the stop's words into one of five names for this read; that sorting is gone, and
no word of a stop is read for this answer. `waits_for_network` was one of those five names and is
now a boolean beside the stop: the install stopped only because the server is not on the owner's private
network, and its page asks for the network's connection in place of "Try again". The same day it
got two facts from **the app's kept records** (`InstallRecord`, `BuildRecord`: small files in the
app's own folder, which only the app's process reads; the program never opens them):

- `last_install`: the newest install for this hub that the app kept a record of on this Mac (with
  `hub` `none`: the newest install of a hub, whatever its address), which is what is left of an
  install after a restart of the app. It is given only while `install` is null, because an install
  that the model holds is the same install in other names, and it is null with no record. Its
  values: `kind` (`hub`, `join`, `mac`: the record's own names, where `join` is a server that
  joins), `outcome` (`running`, `done`, `stopped`, `cancelled`, `interrupted`: its page ended a
  cancelled one, and the app quit, crashed or was updated while an interrupted one ran), `step`
  (where it stood) and `stop`, each of the list of `install`, `waits_for_network`, `steps_done`
  and `steps_planned` (the plan's own count for a hub and for a join), and `seconds_ago`, the
  whole seconds since the record's last change. Never the record's hub, its addresses, its
  server's name or the line of its page.
- `builds`: whole numbers from the records of the servers that the app asked a provider for, of
  every fleet and every run of the app (the newest 40 records): `unjoined`, the servers that this
  Mac never saw join and that can still stand at a provider and be billed, and its three parts by
  what the build left there, `server` (the provider answered with the server), `left_behind` (a
  step failed after the provider made something, and the app could not delete all of it) and
  `not_known`; and `newest_seconds_ago`, whole seconds since the newest of these records last
  changed (null with none), so that the owner knows which try a count is of. No name, no provider
  and no id. A record stays after the owner deleted its server at the provider, so a count is no
  proof that a server exists: the guide sends the owner to the provider's console, and it never
  tells the owner to delete a server. When the owner looked and found none, the agent goes on.

A change of a record moves the read's number when it changes one of these facts (the records' own
notification reads the facts again): a write of a record while `install` holds that install, or
one that changes no count, moves nothing. `seconds_ago` and `newest_seconds_ago` move no number,
and a date of a record that is damaged gives 0, the bound of about 126 years, or null, and never
stops the app. The app reads the two folders one time, off its main thread, when
it starts, and a request of the link waits for that read. The same day **`window` says
`first_run` for the first run's welcome page in front of a manager's setup that never finished**,
also while the window is closed (it said `agent_setup` then, the page behind the one that the
window opens on): with a hub that is not `none` and a reading, `first_run` can be that page,
which is no first run, and `setup_state` gives its page as `welcome` or `paste`.

Since 15 November 2026 it also gives `app_build`: `running`, the build number of the app that
runs; `on_disk`, the build number in the `Info.plist` of the app's bundle on the disk, read at
the call (null when it cannot be read); `offered`, a build newer than `running` that the update
channel offers (the build that installs itself, the one that the channel's last read offered, or
the one that waited when the app last quit), or null; and `state`, by this rule:
`waits_for_restart` when `on_disk` is newer than `running` (an update is in place and the app
still runs the old build, so the owner restarts the app); else `installing` while an update that
the owner started from the window of the sidebar's Update downloads, checks or installs (an update
that the app installs by itself, or from the window of Check for Updates…,
shows as `offered` while it installs, and as `waits_for_restart` when the build is in place);
else `offered` when
`offered` is not null; else `current`. `on_disk` moves no number; an offer and an install do.

**`setup_show`** (marked as a read: it changes no fleet, no server and no file): asks macOS to
bring the app to the front, on one of its own pages. Fields: `page`, which is `front` (the app as
it is, with no change of page, from any page), or for a first run `welcome` or `name` (the first
page of the setup: since 18 November 2026 the app opens "Help improve Founderizer" for it, which
the owner answers with a press of their own, and then "Name your manager", from which the owner's
own Continue goes on; until 15 November 2026 this second page was `vps`, which went past the
name), or a place of
the fleet's own pages (below); and `seen`, the place that `setup_state` gave last (`place`). For
`front`, `welcome` and `name` the short form of before the map passes too (the first run's page
alone, or `none` with no first run), so a caller of an earlier version still works. It refuses,
and says which, when `seen` is not the place that shows now; the refusal names the place that
shows, and says nothing back of what the caller sent. For `welcome` and `name` it refuses when no
first run shows, when the page that shows is not one of the first run's start pages
(`first_run.welcome`, `first_run.paste`, `first_run.vps`: on every other page the owner may be
typing a token, a key or a password that a change of page would erase), when the first run holds
the window, when its work runs, or when an
install of it began. It also refuses `name` while the fleet has its hub and its manager already:
the first run's welcome page then stands in front of a manager's setup that never finished
(`setup_state` gives `hub` as `set` or `answers` there), the manager has its name, and the app
shows the manager's setup after that page (`FirstRunView.noNamePage`). The first run's window checks the ask again when it takes it, so a change in
between counts; the wait for the window has no clock, and ends on its answer, on another ask, on
the window's going or on the end of the call. An ask for the page that shows already changes
nothing in the wizard (not even a failure line on it).

**A place of the fleet's own pages** (the owner's "Yes, build it" of 15 November 2026 to the plan
of the app's pages and actions, whose part 2 has the rules). `page` is then the name that `setup_state` gives a place, and `seen` is the `place` of the
last `setup_state`, in that form only. The rules are pure functions with fixed words
(`SetupShow.refusal` in `OwnerShowRules.swift`), asked twice: when the request comes, with what
`setup_state`'s facts can tell, and again on the main actor in the same turn that changes the
page, with the store's own state and the windows of that moment (`SetupChannel.showPlace`).

- **It opens only these places** (`SetupShow.targetForms`): `needs`, `tasks`, `agents`,
  `agent.<name>` (the agent's chat), `settings.general`, `settings.status`,
  `task.<number>`, `agent.<name>.behaviour`, `agent.<name>.tasks`, `agent.<name>.people`,
  `agent.<name>.can_use`, `settings.secrets`, `settings.knowledge`, `settings.apps`,
  `settings.people`, `settings.team`. A place is on the list only when its page does nothing by
  itself when it shows (a read of the hub, or of the app's update channel, is nothing) and makes
  macOS ask nothing; each page's code was read for that. **Left out for what their code does by
  itself:** `agent.<name>.runs_on` (it carries out a Deactivate that waits in the store, which
  the right-click of the agent's row asks, and its part for the AI provider asks this Mac's
  installer and starts a machine check),
  `settings.servers` (with the connected apps on it makes a code on the hub when it shows, its
  devices make a device's code that a Needs-you answer asked for, and its going ends a stop of
  Turn on) and `settings.backup` (not decided: its row "Where" looks for iCloud Drive on the disk
  when it draws). **Never a target:** `add_server`, `add_agent`, `connect_key`,
  `server.<name>`, `app.<app>`, `agent.<name>.rule`, and each place of an agent's setup, "Setting
  up" or sign-in.
- **It changes the page only from these places** (`SetupShow.fromForms`): `tasks`, `agents`, and
  `needs` while the hub lists no open request. From every other place it refuses, and says that
  the page changes only from the listed places because on every other place the owner can be in
  the middle of typing or of work. The list is narrow in this version, because two reviews found
  that a change of page loses something on the other pages: on Needs you with a request, the
  options that the owner ticked, the request that they chose and a secret's form; in an agent's
  chat, the words in its text field can go to another agent (one field serves every agent's chat);
  Settings › System status loses the state of a run's button, so a second press would send again;
  Settings › General loses a model choice that the hub refused, with its "Try again", and its group
  Updates clears its failure line when it goes (Settings › Updates did so until it went, on 15
  November 2026). These three stay places that it opens.
- **It refuses** while the first run shows or holds the window (its own two pages keep their
  rules), while a setup fills the window, while the app has no reading of the hub, and while a
  card, a sheet, a panel or a menu is open over the page (`over` is `card`). `setup_state`'s
  `show` says which of these holds now.
- **One change of page for each click of the owner that reached the app.** After a show that
  changed the page, the next one is refused (`show` is `shown`) until the app handled a click of
  the owner that reached its main window (`ShownPage.waitsForOwner`; the click is over at its
  mouse-up). Three things are no such click (`ShownPage.handled`):
  - **the click that the app drops** after a change of page. If it freed the next change, a
    caller that waits with `after` and shows again at once would make the app drop every click;
  - **a key**. With a key as an act the same caller did the same: a show; the click is dropped
    and frees the keys; a key frees the next show; and so on. A key ends nothing;
  - **an event that began before the latest show**: a click whose button went down on the page
    before, or an event whose handling still waited on the main queue when the show came. Each
    show that changes the page has a number, and the watch notes it at the mouse-down and at
    the key-down.
  **So of any two clicks of the owner at least one reaches the app**, whole and on the page that
  it was aimed at, whatever keys come between and whenever the caller shows: a pure test plays
  that caller at seven moments of a click, with keys in four positions
  (`aCallerThatShowsAgainAtOnceCostsOneClickInTwo`). The one exception is a short moment, usually
  a few milliseconds and longer while the app's main thread is busy: a show that lands between the
  release of a button and the delivery of its mouse-up finds no button down, and that click then
  does nothing too. A caller that reads the button's state can aim at that moment, and such a show
  costs the owner two clicks in a row. `front`, which changes no page, stays
  allowed. A click whose mouse-up a control of AppKit takes in its own tracking loop (a text
  field, a switch, a slider) is not seen by the app's watch to its end, so it frees no change of
  page: the next click that the watch sees to its end does.
- **It refuses a place that this fleet does not have**, in words: an agent that the hub does not
  list, a task that it does not have, a part that the agent's details do not offer (Tasks and Can
  use are parts of a worker or a lead, and the manager has neither), a section that
  Settings does not offer for this hub; and each place of an agent whose setup, "Setting up" or
  sign-in would show in place of its pages. It judges these by the reading of the hub that the app
  has, which can be minutes old while the hub does not answer. Before the change the app asks its
  own rule of what
  the window draws for the new page (the rule behind `place`): when that is not exactly the place
  that was asked for, it changes nothing. So a show never falls back to another page (General for
  an unknown section, "Task not found").
- **What it does:** the page changes through the app's store, so Back (⌘[) returns to the page
  before and the sidebar's row follows, and the app asks macOS for the front as for `front`. The
  place that shows already changes nothing. No notice says that the page was moved, and nothing is
  added to any page: the agent says in its own window what it opened.
- **A change of page holds the keys and the first click of every owner**, also of one who works
  in the app (`OutsideFront.came` with `pageChanged`): what they type or click at that moment is
  for the page that went (a message in a chat's box), and on the page that came it would do
  another thing (on Needs you a number and Return, or one click, answer a request; on Can use one
  click on "−" takes access away). So the app takes no key press, and it drops the owner's first
  click in it (its mouse-down, its drags and its mouse-up): that click only ends the hold. **No
  page changes while the owner holds a mouse button down**: the app reads the button right before
  the change, and the tool refuses with fixed words ("The owner holds a mouse button down now ...
  Call setup_show again."), so a change never cuts a click in two. It is no value of `show`,
  because nothing observes a button. **A double or a triple click is one click** (a mouse-down
  with a click count above 1 that follows a dropped mouse-down is dropped too, and so a fast
  second click close to the first). The
  hold comes before the page changes. It also ends when the app leaves the front: the owner who
  comes back sees the page that came. A show of the place that shows already changes no page, and
  holds nothing new for an owner who was at work in the app. Each other watch of the app's keys
  asks the hold first (Command with 1 to 9, the paste watches, the page keys and Escape on Needs
  you, the keys of the app's own menu), so no key that the hold drops acts before it. Each watch
  of the app's mouse-downs asks one function of the hold, which gives one answer for one event
  whichever watch asks first (`AppFront.reaches`; the rule keeps the event's number and time): so
  a right click or a Control click that the hold drops opens no menu of the app. A test finds
  every event watch of the app, and fails for one that is not on its list.
- **It marks nothing as read.** The app counts an agent's open chat as read. A chat that
  `setup_show` opened does not count until a click or a key of the owner reached the app's main
  window **and that chat still shows after the app handled that click or key** (`ShownPage`; the
  app's watch tells the store on a later turn of the main queue than the mouse-up or the key). So
  the first click after the change of page, which the app drops, marks nothing; a click or a key
  that began before the show marks nothing; the click that
  leaves the chat does not mark it; a click in another window of the app (Report a
  problem) does not count; and a new name of the agent keeps the mark. A change of page by the
  owner ends it: the chat that the owner opens counts as before. A click whose mouse-up a control
  of AppKit takes in its own tracking loop (a text field, a switch) is not seen by the watch, so
  such a click alone marks nothing: the chat stays not read until the next key or click that the
  watch sees.
- **A refusal never repeats a text that the caller sent**, with one limit: it can name the place
  that was asked for, and the place that shows, in their fixed form (fixed words, an agent's name
  in the narrow alphabet, a task's number), which the app made itself. A `page` that is no name of
  a place gets one fixed sentence, and so does a field that the tool does not take.

It never presses anything, and it gives back the
state as `setup_state` does, with `"front": "asked"`: macOS was asked, which says nothing of
whether another app stays in front. **After it, the app takes no key press until the owner's first
click in its window**, so that keys which the owner typed for another window do nothing in the app. The
same holds after each `guide` and after a start of the app by its program. It does not hold when the app
was in front and the owner clicked in it since it came there, unless the call changed the page;
after a call that changed the page the first click is dropped too. Each hold ends at a click in
the app and when the app leaves the front
(`OWNER-MCP-BOUNDARY.md` 7b has the reason and the limits). **Who asks macOS:** the app asks first, with its own
activate, and then the program runs `/usr/bin/open` on its own bundle, with no shell and no word
of the request, after each `setup_show` that the app took, and `founderizer-cli guide` does the
same after its sign to the app. On a test Mac on 14 November 2026 (macOS 26.6, Terminal in front)
the app's own activate left Terminal in front 5 times of 5, and `open` from another process brought
the app to the front 3 times of 3.

**`save_bot_token`** (a write, so `founderizer-cli write` and the MCP form take it, and `call` does
not): a Discord or Telegram bot's token to the hub, as the app's own Discord or Telegram page sends
it, or its delete. Its fields are `account` (a Discord or Telegram chat account that the fleet has
already: the tool makes none),
`from` (`file` with `path`, `stdin`, or `clipboard`), `replace` and `delete`. A save for a bot that the
bridge reports as connected now needs `replace` true; in every other state a save replaces what is
there, and `replaced` says so. The token is never a field and never a word of
the command line: the program reads it from the file, or from its standard input as a pipe of a
program (only with `write`; the MCP form refuses `stdin`, because its standard input is the
protocol), and sends it to the app as a value part after the request line, 64 KiB at most, with no
`path`. With `from` `clipboard` (with `write` and in the MCP form) the program reads nothing and
sends only the fields: the app reads the clipboard itself, last, only for a call that passed every
other check, and after a save that the hub confirmed clears it when nothing else changed it since
the read. The app checks the token itself, of the account's app's form (each app's token goes only to a bot
of that app), and sends it only while its reading of the fleet is current.
It answers `account`, `set` and `replaced` (null when the hub does not say), and for the clipboard
`clipboard` (`cleared` or `kept`), never the token. No command lock: the app does the
write, as its page does. The value part and what any process of the owner's user can do with the
tool: OWNER-MCP-BOUNDARY.md section 7b.

**`save_secret`** (a write, so `founderizer-cli write` and the MCP form take it, and `call` does
not; since Founderizer 0.1.266): a NEW login or a NEW API key of the fleet into the fleet's central
vault, as the app's own form Add secret saves a new value with no grant. The app seals the value to
the central vault's key, the hub gets the entry of its list of secrets, and the hub passes the
sealed copy on to the vault. The tool gives the secret to no agent, replaces nothing and sets no
site itself.

- **Its fields:** `kind` (`login` or `api_key`), `from` (`file` with `path`, `stdin`, or
  `clipboard`) and `request_id`. A login takes `url` (the address of its sign-in page) and
  `username`, and no `env`. An API key takes `env` (its variable name, by the hub's own rule), may
  take `url` (the address of its service), and takes no `username`. A login's name in the list is
  the host of its `url` with its `username`, and a key's name is its `env`: the tool's words tell
  the agent to put nothing secret in them. For an API key with an https `url`, only the scheme,
  the host and the port go to the hub, which can then give the key its site from its own table of
  well-known services. The whole address stays in the value that the vault keeps.
- **The value** (a login's password, or the key) is never a field, never a word of a command line
  and never a word of a chat. It comes as the bot token does: from a file, or from a program's pipe
  with `stdin` (only with `write`; never `pbpaste`, an echo or a here-string), which the program
  reads and sends as a value part with no `path`; or from the clipboard, which the app reads
  itself, last and one time, and clears after the save when nothing else changed it since the
  read. The agent never sees, types or repeats the value, and never asks the owner to paste it
  into a chat.
- **The one line end.** The value is text of 8 characters or more, at most 4096 bytes, with no
  white space and no invisible character. The app takes nothing off a value but the one line end
  (LF, or CR LF) at the very end of a file's or a pipe's text. Every other white space or invisible
  character at an end, and a text of two lines, is refused. The clipboard's text is taken as it is.
- **A save can take longer than its call.** The answer then says `state` `running`, with `stage`
  `registering` or `storing`, and the save goes on in the app. A later call with only `request_id`
  reads its state and changes nothing. The same call again with the same fields, the same `from`
  and the same `request_id` goes on with that save and makes nothing twice. `founderizer-cli` makes
  the id when the caller gives none, and the words that ask for another call name the id.
- **Only to the pinned key.** The app seals only to the vault key that this Mac pinned. With no
  pin, with another key, with no recovery key in the vault, or with a vault that does not answer,
  nothing is sent, and each case has its own sentence. For another key the agent tells the owner
  and saves nothing until the owner knows why, and never sets the vault up again to get past it.
- **Only a new secret.** A name that the list has already is refused. The owner replaces a secret
  in Founderizer, on Secrets, and saves a login with a seed for one-time codes there too.
- **Its answers.** When the save is done: `request_id`, `state` `done`, `reference`, `title` and
  `kind`, and after a save from the clipboard `clipboard` (`cleared` or `kept`). No answer has the
  value, its length or a fingerprint. A refusal is a fixed sentence that quotes no field's text
  and none of the hub's words: only the entry's reference, the hub's status number and the save's
  own `request_id` change in one.
- **After a save** no agent holds the secret. `grant_access` of a secret writes the grant into
  the fleet's list with no signature of the owner's, and the central vault seals a copy for a
  server only for a grant that the app signs with the owner's own key for an agent on that server
  (`POST /ui/vault/grant`, which is no tool), or for a secret that the owner signed into the
  grantable pool. A new secret is in no pool, no grant of it is signed and no server's vault holds
  a copy of it, so a grant from `grant_access` would bring its value to no server. Since 16
  November 2026 `grant_access` refuses that give when the hub's reading of the vault shows it, and
  writes nothing then ("A give of a secret that would reach no server", below), and the guide tells
  the agent not to try it. Since the same day the app's program has `grant_secret` (below), which
  makes the app sign the grant with the owner's key and write it into the list, as the owner's own
  Give in the Founderizer app, on Secrets, does.

No command lock: the app does the write, as its form does. What any process of the owner's user
can do with the tool, and what a refusal tells of a file that a caller names:
OWNER-MCP-BOUNDARY.md section 7b.

**`grant_secret`** (a write, so `founderizer-cli write` and the MCP form take it, and `call` does
not; the owner, 16 November 2026: "Yes, build it"): one secret of the fleet's list to one agent
with the owner's signature, or its end, as Give and Take back on the app's Secrets page do. The
app signs the owner's statement of the grant with the owner key of this Mac and sends it
(`POST /ui/vault/grant`), and the hub writes the grant into the fleet's list
(`POST /ui/secrets/grant`). It asks the owner nothing (the owner, 15 November 2026, to "Should
every change that your agent makes the app sign need your touch (Touch ID)?": "No touch"). It has
no value part: no secret's value passes it, and no answer has one. Nothing of it shows on the
app's screen.

- **Its fields**, all three required, and no other: `login` (the secret's reference as the fleet's
  list has it: `bws://` and a UUID in lower case, never with `secret:` before it), `agent` (the
  agent's name as the team has it) and `level` (`use`, `read`, or null to take the secret back). A
  call with no `level` is refused: a field that was forgotten takes no access back. The program
  checks the fields and sends them, and the app checks them again itself.
- **What must hold before anything is sent**, in this order, each with its own fixed sentence that
  ends "Nothing was sent.": the app's reading of the fleet is current, and its hub serves the
  Secrets page with its grants; the hub lists `signed_grants` (on a hub without it the sentence
  names `grant_access`, which gives a secret there); one read of the team and one read of the
  vault's page went; the page names the fleet; the hub has a reading of a central vault; the hub's
  newest read of that vault did not fail; and this Mac holds the fleet's owner key (only the Mac
  that set up Founderizer Vault signs). **For a give** also: the list has the secret; the fleet
  has the agent; the agent is a worker or a lead; the hub names a server for it; `read` only for
  an API key; no second API key of one variable name read by one agent (the hub's own rule,
  said before the signature goes; the sentence sends the agent to the owner for which of the two
  keys that agent reads, and names no take-back); and, last, the hub answered the app in this
  launch, and its clock and this Mac's do not differ by more than an hour (the rule of the app's own
  controls that sign; before that answer, and while the app shows another hub, the call is not
  ready). **A take-back** makes none of the checks of a give, and does not wait for the clocks: an
  end goes for whatever the list has, and the hub answers in its own words for an agent or a secret
  that it does not know. The door is never a holder of this tool: its name is
  refused, in a give and in a take-back, as an agent that the fleet does not have.
- **The vault's state, from the page's `central` and `error`** (`GET /ui/vault`). The hub keeps a
  reading of the central vault only after a read that the vault answered, and a later read that
  fails keeps that reading and sets `error` (`hub.py` `central_read`). So `central.ok` says
  nothing by itself, and the tool reads three cases. No `central` (with an `error` or with none):
  the hub has no reading. That is a fleet with no central vault, or a fleet whose vault the hub
  has not read since it started, and the page does not tell the two apart: the sentence asks for
  the same call in a minute, then for the owner's word on whether the fleet has Founderizer
  Vault, and it names `grant_access` only for a fleet that has none. A `central` and an `error`
  (or an `ok` that is not true): the hub's last reading failed, and the sentence asks for the same
  call in a minute. A `central` with `ok` true and no `error`: the call goes on.
- **One call writes at a time.** A call that comes while another one is at its writes is refused,
  and sends nothing: two calls that cross could end with a grant in the list whose signature the
  other call ended. The app's own pages are not in that line.
- **The order of the writes** keeps the vault the narrower of the two, as the page's own does. A
  give: the signed `grant` for the agent's server, and then the hub's grant. A take-back: the hub's
  end of the grant, and then the signed `ungrant`. A call whose caller went away before its first
  write sends nothing. From its first write on, a call goes to its end also when its caller went
  away: its writes run in a task of the app's own, which takes no cancel from the call, so a give
  leaves no signature without its grant and a take-back no ended grant with its signature. Each
  request ends by the time limit of its own client.
- **Its answer** when each write went: `login`, `agent`, `level`, `signed` true, `server` (a give:
  the server that the grant was signed for), `changed` (the hub's receipt: false for a grant that
  the list had already at this level, which is how a grant that `grant_access` wrote with no
  signature is repaired), `vault` (the agent's vault access when the receipt has it: `before`,
  `after`, and `missing` with the hub's own codes) and `note`, of fixed English sentences: what the
  Secrets page's own note says after a grant, and for a give when the value arrives: when the
  central vault holds the value and that server's vault takes deliveries, the central vault sends
  it at the hub's next pass, usually within a minute (the hub's reconciler delivers only a secret
  that the central vault has, `central_plan`, and a delivery that failed waits up to six hours
  before the next try, `CENTRAL_RETRY`), and `fleet_read` with the page `vault` then lists the
  secret under `held` for that server.
- **When a write fails.** A certain refusal is the hub's own status under 500: the tool's own
  sentence comes first, and the hub's words after it, as `grant_access` gives them (they can hold
  a reference, an agent's name or a variable's name, never a value). No answer, an answer that
  could not be read and a status of 500 or more are "not known".
  - A give that the app could not sign (the owner key's item could not be read, as on a locked
    Mac, or the key made no signature): nothing was sent, and it is never "not known". The
    sentence says that this Mac held an owner key a moment ago and that the app could not sign
    with it now, and asks for the same call later.
  - A give, the signed statement refused: nothing was changed. Not known: call again in the same
    way (a second signature of the same grant is no error: the vault keeps the newer one).
  - A give, the statement taken, then the hub's grant refused: the app reads the team one time
    more and decides by that read alone, because the owner's own Give in the app can have made the
    grant since the call's first read. No grant of this secret for this agent in that read: the
    app signs the `ungrant` and sends it, and the refusal says that the list has no grant of this
    secret for this agent and the vault no signed grant of it for this agent (not that nothing is
    changed: a signed grant is the server's, and while it stood another agent on that server that the
    list gives the secret to could get the value); when that
    `ungrant` fails, it says that a signed grant stays in the vault with no grant in the list, and
    that `grant_secret` with `level` null ends it. A grant there, at any level: no `ungrant`; the
    list's grant stays as it is, and the signature stands for it. A read that failed: no
    `ungrant`; the sentence sends the agent to the team's page first. When the list has no grant
    of this secret for this agent, `grant_secret` with `level` null ends the signed grant; when it
    has one, the agent changes nothing, because the signature stands for it (the owner's own Give
    can have made that grant, and a take-back would end it). A status of 409 from
    `POST /ui/secrets/grant` is a certain
    refusal as each other status under 500: that route takes no base version of `team.json`.
  - A give, the statement taken, then the hub's grant not known: the app signed the grant, and
    whether the list has it is not known. Call again in the same way, or read the team's page.
  - A take-back, the hub's end refused: nothing was changed. Not known: call again in the same way.
  - A take-back, the hub's end taken, then the `ungrant` failed in either way: the list's grant is
    ended, so the agent's access is ended, and the owner's signed grant stays in the vault. The
    same call again ends it: the hub's end is then no change, and the signature's end is sent
    again.
  - No answer of the app at all (the program's own words): what the app signed and wrote is not
    known. The same call again is safe for a give and for a take-back, and `fleet_read` with the
    pages `team` and `vault` shows the list's grant and the signed grants.
- **What it does not do:** the pool (`share_secret`, below, signs a secret into it, and
  `share_resource` signs nothing), the door, an answer to a secret request, a replace of a value,
  and a grant on a fleet with no central vault, which `grant_access` gives.

No command lock: the app does the writes, as its page does. What any process of the owner's user
can do with the tool, its traces and its limits: OWNER-MCP-BOUNDARY.md section 7b.

**`share_secret`** (a write, so `founderizer-cli write` and the MCP form take it, and `call` does
not; the owner, 16 November 2026, to "the pool's signed tool next (who may give a secret)": "Yes,
build it"): who may give one secret of the fleet's list, with the owner's signature, or its end, as
"Who may give it" on the app's Secrets page does. The app signs the owner's statement that puts the
secret into the grantable pool with the owner key of this Mac and sends it (`POST /ui/vault/grant`),
and the hub writes the owner's standing for the secret (`POST /ui/resources`): the fleet manager
may then give the secret itself to any worker or lead, at most at `max`. A give of the manager is a
grant in the list with no signature, and the central vault sends a value for it only for a secret
of the pool, or to a server for which the owner signed a grant of that secret. The tool asks the
owner nothing ("No touch"), has no value part, and shows nothing on the app's screen.

- **Its fields**, both required, and no other: `login` (the secret's reference as the fleet's list
  has it: `bws://` and a UUID in lower case, never with `secret:` before it) and `max` (`use`,
  `read`, or null so that only the owner gives the secret again). A call with no `max` is refused: a
  field that was forgotten ends no standing. There is no `to`: the hub keeps one audience, every
  worker and lead, and the tool always sends `workers`. The program checks the fields and sends
  them, and the app checks them again itself.
- **What must hold before anything is sent**, in this order, each with its own fixed sentence that
  ends "Nothing was sent.": the app's reading of the fleet is current, and its hub serves the
  Secrets page; the hub lists `resource_grants` (on a hub without it the sentence says that it keeps
  no standing at all) and `signed_grants` (on a hub without it the sentence names `share_resource`,
  which sets who may give a secret there); one read of the team, one read of the resources and one
  read of the vault's page went; the page names the fleet; the hub has a reading of a central vault;
  the hub's newest read of that vault did not fail (the three cases of `grant_secret`'s, with
  `share_resource` in the place of `grant_access`); and this Mac holds the fleet's owner key. **For a
  standing** also: the list and the resources have the secret (one sentence for both); `read`
  only for an API key; and, last, this Mac's clock and the hub's do not differ by more than an hour,
  as for a give of `grant_secret`. **A take-back** makes no check of the secret and does not wait for
  the clocks: an end goes for whatever the hub has, and the hub answers in its own words.
- **One call writes at a time**, in a line of the tool's own: a call that comes while another one
  is at its writes is refused, and sends nothing. The app's own pages and `grant_secret` are not in
  that line.
- **The order of the writes** keeps the vault the narrower of the two, as the page's own does. A
  standing: the signed `pool` statement, and then the hub's standing against the base of the
  call's read of the resources. A take-back: the hub's end of the standing against that base, and
  then the signed `unpool`. A call whose caller went away before its first write sends nothing;
  from its first write on, it goes to its end also when its caller went away, as `grant_secret`
  does. Each request ends by the time limit of its own client.
- **Its answer** when each write went: `login`, `max` (null for a take-back), `to` (`workers`, for a
  standing), `signed` true, `changed` (the hub's receipt: false for a standing that the hub had
  already, which is how a standing that `share_resource` wrote with no signature is repaired) and
  `note`, of fixed English sentences. For a standing: that the hub had it already, when it changed
  nothing; that the fleet manager may now give the secret itself to any worker or lead, at most at
  that level (for `read`, the key's value then goes into the sessions of each agent that the manager
  gives it to at `read`), and that the grants in the list do not change with the standing
  (`save_resource`); that the hub told the manager, when the standing changed; and that, when the
  central vault holds the value, it sends it to the server of each worker or lead that the fleet's
  list gives the secret to, now and after each give of the manager, where that server's vault takes
  deliveries, at the hub's next pass (usually within a minute; a delivery that failed waits up to six
  hours before the next try). For a take-back: the hub ended the standing and the app ended the pool
  statement; the grants that the manager gave from it stay in the list, and the central vault takes
  its copy back from each server for which the owner signed no grant of the secret, where that
  server's vault takes withdrawals, at the first pass of the hub at which that server takes part (its
  vault reports to the hub, and the owner's pin is its vault's key), so that a server that is off or
  not pinned keeps its copy until then, and a withdrawal that failed waits up to six hours before the
  next try (`central_plan`, `can_withdraw`, `CENTRAL_RETRY`); or, when the
  hub had no standing, that it changed nothing and the end of the statement went, and that if the
  secret was in the pool the central vault takes its copy back from those servers in the same way.
- **When a write fails.** A certain refusal is the hub's own status under 500, with the tool's own
  sentence first and the hub's words after it; no answer, an answer that could not be read and a
  status of 500 or more are "not known".
  - A standing that the app could not sign (the owner key's item could not be read, or the key made
    no signature): nothing was sent, and it is never "not known".
  - A standing, the signed `pool` refused: nothing was changed (the hub refuses here, with a 409, a
    statement for a secret that a model account names). Not known: call again in the same way (a
    second statement of the same pool is no error: the vault keeps the newer one); if the vault took
    it, the central vault can send the value meanwhile, as below.
  - **A 409 of the hub's standing**, in a standing and in a take-back alike. `POST /ui/resources`
    answers 409 most often when its base moved (`team_changed`); the hub also answers 409 for a
    generation that changed and when its checkout cannot take the commit (`commit_kit_file`). So the
    app does as its own rule for a conflict says (`HubError.conflict`): it reads the resources again,
    and only a base that moved was the stale one.
    - That read fails: a standing says that the standing was not written, that the owner's signed
      pool statement is in the vault and that, while it stands with no standing, the central vault can
      send the value to the server of each worker or lead that the list gives the secret to; the next
      step is the same call again, and `max` null only when the owner no longer wants the standing. A
      take-back says that this call changed nothing (not the hub's standing, and not the pool
      statement), and asks for the same call again.
    - The base is the one that was sent: a certain refusal. A standing decides by that read, as below;
      a take-back says that the hub refused the end, with its words.
    - The base moved and this secret's standing is the one of the call's first read: the app sends
      one more time with that read's base and goes by that answer. A second refusal of a standing is
      decided by one more read, as below; a second 409 of a take-back says that this call changed
      nothing.
    - The base moved and this secret's standing with it (the owner's own control can have changed
      it): no second send, because it would undo the owner's newer change. A standing decides by that
      read, as below, with words that say that the standing changed while the call ran and, last,
      that the agent reads `fleet_read(page="resources")` and asks the owner which standing they want
      before any further call for this secret (a new call would take the owner's change as its first
      read and write over it). After a refusal whose own step is the end of the statement that this
      call left, that end comes first and needs no question, and the words then say that no standing
      for this secret goes again before the owner's answer. A take-back whose read shows a standing that is not the one of its first read
      (another level, or one where there was none) says that this call changed nothing and sends the
      agent to that page and to the owner; one whose read
      shows no standing (another writer ended it, such as `share_resource` with no max, which leaves
      the pool statement) has what it asks of the hub, so it sends nothing more there and goes on to
      the signed end, and its note says that the standing ended while the call ran.
  - A standing, the statement taken, then the hub's standing not known: the app signed the secret
    into the pool, and whether the hub wrote the standing is not known; while the statement stands
    with no standing, the central vault can send the value. The next step: read
    `fleet_read(page="resources")`, and call again in the same way when this secret's standing there
    is not the one of this call (no standing, or another `max`).
  - A standing, the statement taken, then any other certain refusal of the standing: the app reads
    the resources one time more and decides by that read alone, because the owner's own control can
    have written a standing since the call's first read. No standing for this secret in that read:
    the app signs the `unpool` and sends it, and the refusal says that the secret is out of the pool
    and that, if the central vault sent the value to a server while the statement stood, it takes it
    back at a later pass from each server for which the owner signed no grant of it, where that
    server's vault takes withdrawals (a pass of the hub can deliver between the `pool` and the
    `unpool`). When that `unpool` fails, it says that a signed pool statement can stay in the vault
    with no standing in the hub, that the central vault can send the value meanwhile, and it sends the
    agent to `fleet_read(page="resources")` first, to end the statement only when this secret has no
    standing there. A standing there, at any level: no `unpool`; the hub's standing stays, and the
    pool statement stands for it. A read that failed: no `unpool`; the sentence sends the agent to
    `fleet_read(page="resources")` first, in the same way.
  - A take-back, the hub's end: a 409 goes as above. Another certain refusal: this call changed
    nothing. Not known: call again in the same way.
  - A take-back, the hub's end taken (a change, or no change for a hub that had no standing), then
    the `unpool` failed (the vault refused it, or it did not answer) or its outcome is not known: the
    hub has no standing for this secret, so only the owner gives it; a pool statement of this secret
    can stay in the vault, and the central vault
    can still send the value meanwhile. The same call again ends it: the hub's end is then no change,
    and the end of the statement is sent again.
  - No answer of the app at all (the program's own words): what the app signed and wrote is not
    known. The same call again is safe for a standing and for a take-back, and it signs the pool
    statement or its end again; `fleet_read` with the pages `resources` and `vault` shows the hub's
    standing and the signed pool as the hub last read it (`central.pool`), which can be a minute old.
- **What it does not do:** a grant to one agent (`grant_secret`), an audience other than every
  worker and lead, the door, an answer to a secret request, a replace of a value, and a standing on
  a fleet with no central vault, which `share_resource` sets.

No command lock: the app does the writes, as its page does. What any process of the owner's user
can do with the tool, its traces and its limits: OWNER-MCP-BOUNDARY.md section 7b.

**`answer_secret_request`** (a write, so `founderizer-cli write` and the MCP form take it, and
`call` does not; the owner, 16 November 2026, to "Should I build the signed answer to an agent's
secret request next?": "Yes, build it"): the answer to one request of an agent for a secret, with a
secret that the fleet's list has already, as "Answer with it" does in the app's form of that request
on Needs you. The app gives the secret to each agent of the call with the owner's signed grant, as
`grant_secret` gives it (the signed `grant` for the agent's server, then the hub's grant), and then
the hub answers the request (`POST /ui/needs/<need>/secret` with the reference): the agent that
asked gets the hub's own words, which name the secret, its reference and who holds it, and never a
value. The gives come first, so that the hub's answer names the agents that hold the secret, and a
task that waits on the request goes on with it when the agent that asked holds the secret then. It
asks the owner nothing, moves no value, and reads no file and not the standard input: a new value
goes into the vault first with `save_secret`.

- **The fields**, all three required: `need`, the id of the Needs-you item as `fleet_overview`
  gives it under `needs_you`, a JSON integer from 1 to 2147483647; `login`, the secret's reference
  (`bws://` and a UUID in lower case); `give`, an object of at most 12 agents (the hub's bound of a
  request's proposal), each agent's name with `use` or `read`, where `{}` answers and gives the
  secret to no agent. The agent that asked gets the secret only when `give` names it or when it
  holds the secret already; the answer closes the request either way. No refusal of the fields
  quotes anything of the request.
- **What the app checks, in this order, before it sends anything:** a current reading of a hub that
  serves Secrets; only for a call with a give, that the hub lists `signed_grants`; one read of the
  hub's state for the request, one of the fleet's list, and only for a call with a give one of the
  vault's page. Then the request: it is of the database that the app reads, it is there, it asks
  for a secret, it has no answer, and its door: a request for the door (its `secret` has `door`, or
  its proposal `give` names the door) has `door` with `use` in `give`, and no other request has
  `door` there (below). Then
  the secret: the list has it, and it fits the request as in the form's own list (the same kind; an
  API key of the request's variable name; a login whose title starts with the request's host). Then,
  only for a call with a give, what `grant_secret` checks for a give: the fleet's id, the central
  vault's reading, the owner key of this Mac, and for each agent, in the byte order of the names,
  that it is a worker or a lead with a server, `read` only for an API key, and no second key of one
  variable name read by that agent; and, last, that this Mac's clock and the hub's do not differ by
  more than an hour, as for a give of `grant_secret` (a call with `give` `{}` signs nothing and does
  not wait for the clocks). A refusal about one agent names that agent, whose name passed
  the form of an agent's name; nothing else of the request is quoted.
- **A request for the door** (since 17 November 2026; the owner, that day, of the steps that their own
  agent left to them, among them a press of Full access on one of their servers: "why can't you press
  Full access on <server> for me?") is answered as the app's form of that request answers it: the
  form always gives such a request's secret to the door, with a signed grant of the door's own
  (`SecretEntryView.doorGrant`), and then answers it; for a request whose `secret` names a key of the
  door, the hub then keeps the secret as that key of the door (`hub.py` `save_door_credential`). So
  `give` must name `door` with `use`: a request for the door with no `door` in `give` is refused, and
  so is the door at `read` (the door uses a secret and never reads it) and the door in `give` of any
  other request. A request whose `secret` names a key of the door asks for a key that the door alone
  holds (its proposal is the door alone, so the form shows no row of an agent, and the hub's answer
  says that no agent holds the key): its `give` is `{"door": "use"}` and nothing more. A request
  whose proposal names the door beside agents can give those agents too, as the form's rows can. The
  door's give goes in the byte order of the names with the others: the app signs a grant for the
  door's own name in the central vault (the machine `door`, as the form signs it), then sends the
  hub's grant to the door (`POST /ui/secrets/grant` with the agent `door`). When the hub refuses that
  grant, the app signs its end at once, with no read of the list: the hub's own check refuses the
  door's grant only when the door does not hold the secret after it, and the team's page does not
  show the door's hold. A refusal of the whole command before that check (the hub's generation
  moved) refuses the end in the same way, and the signature then stays. The door's entry in `given`
  has no `server`. For a request for a key of the door, the same call again after the answer went
  says that the hub took that answer only while the door held the secret (the hub keeps such a key
  only then). When a give stands and the call did not answer, the words send the caller to the owner
  about the door, never to `grant_secret`, which still gives the door nothing and takes nothing back
  from it.
- **One line of writes with `grant_secret`.** Both tools write grants, and two calls whose grant
  writes cross can end with a grant in the list whose signature the other call ended. So one call
  of either tool writes at a time, and a call that comes meanwhile is refused with one sentence
  that names both tools. A call whose caller went away before its first write sends nothing; from
  its first write on it goes to its end without its caller.
- **A give that fails stops the call.** The gives go in the byte order of the agents' names. The
  first one that does not end in a grant stops the call: no later give goes, and this call does
  not answer the request. The refusal names the agent, the agents that got the secret before it,
  and that this call did not answer the request (the owner, an agent or the hub can have closed it
  meanwhile), with the meaning of `grant_secret`'s own sentence for that failure. The same call
  again is safe: a give that went is given again with no change.
- **The answer's own outcomes.** Taken: the result has `need`, `login`, `answered` true, `given`
  (for each agent `agent`, `level`, `server`, `changed`, `vault` when the hub says it, and `note`;
  the door has no `server`) and `note`; no free text of the hub is in it. Refused because the request has an answer already
  (the hub's code `request_answered`): the app reads the request one time more and says which it is:
  this secret, from an answer before this one; or a close that came first: the owner's decline or
  another secret, or a close by an agent or the hub. The gives of the call stand then, and **the
  tool takes none back**: the request was closed first, so the words send the caller to the owner,
  who says whether those agents keep the secret (`grant_secret` with `level` null takes it back
  from one). Every other certain refusal (one is for a request that is gone): this call did not
  answer the request, with the hub's words after the tool's sentence, the gives that stand, and the
  same ask of the owner. Not known: the same call again, which says that the request has its answer
  with this secret, and sends nothing, when the answer went.
- **What it does not do:** a new value (`save_secret` first), a replace of a value, a decline
  (`decline_secret_request`), a give to the door outside a request for the door, a take-back, and a
  give on a fleet with no central vault, where `grant_access` gives the secret and this tool then
  answers with `give` `{}`.

No command lock: the app does the writes, as its form does. What any process of the owner's user
can do with the tool, its traces and its limits: OWNER-MCP-BOUNDARY.md section 7b.

**`answer_needs_you` on the door's card** (since 17 November 2026; the owner, that day, after their
agent left them two presses on such cards: "why can't you press Full access on <server> for me?"). The
door's card of a call that the door refused has two answers that let something through: its first
option, the yes (`choice` 0; "Run it once" on the door's card of a run), the owner's yes to the item's
door call, and on the door's card of a run, "Run one root script on <server>?", Full access on
<server> (`choice` 1), the owner's mode of that server. The hub takes either press only with a
statement in its form beside it, and the door checks the owner key's signature of that statement
itself (`hub.py` `phone_submit`: a press of either with no statement is refused with 409, and the
item stays open; `test_server_access` holds it). Only the app holds the owner key. So the program's
`answer_needs_you` sends such a press to the running app, which signs it as the owner's own press of
that option signs it and sends it, with no question to the owner (their "No touch" of 15 November
2026). Every other answer goes from the program to the hub as before, with no signature. The
program's own words of the tool say so, after the words that `owner_mcp.py`'s table gives it
(`AnswerDoor.description`): this server cannot sign, and the hub refuses such a press from it. One gap
stays, in the hub: on a door card whose options combine (`multi`, which the hub refuses only on the
door's card of a run), ticked options (`choices`) with the yes among them close the card with no
statement, and the door then refuses the call again; and on such a card the hub keeps a signed press
of the yes as a ticked option, so the same call again says that the item has another answer.

- **The route, in the program.** Only a `choice` of 0 or 1, as a JSON integer, with no `answer` and
  no `choices`, makes the program read the hub's state (one `GET /ui/state`, which also gives the
  generation that a command after it carries). When the item of `need` there has a door call (a
  `door_call` that is not empty), and for Full access also a server (`door_host`), the program sends
  `need`, `choice` and the generation that it read (`db`) to the app on the link, and the hub gets no
  answer from the program. The item's answer does not decide the route: the app says whether the item
  has its answer, so that the same call again after a lost answer reads that. A wrong `need` is
  refused before any request, as on the other route. `owner_mcp.py` keeps its generation between
  calls, so in a long session this read is one request more than it makes for the same answer, and a
  read that fails refuses such a call before anything is sent; `owner_mcp.py` sends such a press to
  the hub, which refuses it for want of a statement.
- **What the app checks, in this order, before it sends anything:** the fields, each in its form
  (no other field, and no part after the request line); a current reading of the fleet; that its
  database is the one that the program read (an item of the same id in another hub or database is
  another item); one read of the hub's state of its own, and the item of `need` in it; that this
  option of that item carries a signed statement, by the same facts; and that the item has no answer
  (an answer with this option has its own sentence). When the hub's database is not the one that the
  program read, the words send the caller to the item again first: an item of that id can be another
  item then. Then the signature, by the one rule of the owner's own press (`DoorCallSigning.maker` in
  the app): the hub lists `door_calls` for the yes and `door_modes` for Full access; Run it once of
  the door's card of a run only for the script that
  the card shows (`DoorCall.checked`: the card's server, its script whole and in plain text, and the
  hash of that server and script is the call's), and Full access only on the door's own card of that
  server (`DoorCall.names`); the fleet's id from the central vault's status; the owner key of this
  Mac; and the signature itself. Each "no" has its own fixed sentence, and nothing is sent. The
  request takes no statement, no hash, no server and no script from its caller.
- **The one write:** `POST /ui/needs/<need>` with `choice`, `statement` and `signature`, under a new
  request id of the app, as the owner's own press sends it, and no request of the app's outbox. Taken:
  the result has `need`, `choice`, `answered` true, `signed` (`door-call` or `door-mode`), `server`
  (the card's server, in a server's own form) and `note`, and no free text of the hub or of the card.
  Refused because the item has its answer (the hub's code `request_answered`): one read more says
  whether that answer is this option. Every other certain refusal has the hub's words after the
  tool's sentence; one of them is the hub's own "the door takes only a newer one: answer again" for
  a mode whose time is not after the newest of that server. Not known: the same call again, which
  says that the item has its answer with this option, and sends nothing, when the answer went. A
  call whose app is slow (each read and the write have their own time limits, more than a minute in
  all at the worst) can end in "not known" while the app still works on it: the same call again then runs beside
  it, and the hub keeps one answer of the item.
- **What it does not do:** sign anything that the owner's own press would not sign, press an option
  of an item with no door call, or answer in words: words that are the words of a signed option get
  the hub's own refusal ("needs the signature of the owner's key, and words carry none").

No command lock and no line of writes: the app makes one write. A second press of the same item
reads the item's answer and sends nothing; only a press that runs at the same moment as the first
one reaches the hub, which refuses it because the item has its answer, or, for Full access signed in
the same second, because its mode is not newer than the first one's ("answer again"). What any process of the
owner's user can do with it, its traces and its limits: OWNER-MCP-BOUNDARY.md section 7b.

**`prepare_problem_report`** (a write, so `founderizer-cli write` and the MCP form take it, and `call`
does not): the owner's own agent writes a problem report, and the owner sends it (the owner, 15 November
2026: "does admin mcp have some sort of bug_report tool call so we can receive them somehow?"). Its one
field is `text`, 1 to 4000 characters: what went wrong, what the agent tried and what the tools answered.
The app opens its own window Report a problem (Help › Report a problem) with that text in its box, beside
the facts that the app adds itself, and with one more fact, "Written by: Your AI agent", which is on the
screen and in the report. **It sends nothing**: the owner reads the report, gives the address for the
answer and presses Send, so the form's rule stays whole, that nothing travels that the owner has not read.
A sent report goes where each report of the app goes: to the website's `api/report`, which keeps it,
mails it to support and answers with a reference (`FR-<n>`). The tool refuses a text that holds something
like a key (the form's own check), a part after its request line, and each other field. It never writes
over text that the owner wrote or changed in the form: it fills an empty box, replaces an agent's text
that nobody changed, and replaces the unchanged text of a report that was sent. The fact stays while the
box still holds the agent's text whole; when the owner changes that text, the report is the owner's own. It answers `{"shown": true}`, and the window
takes no key press until the owner's click, as after each front from outside. The hub's own record of
its faults is the page `diagnostics` of `fleet_read` (`GET /ui/diagnostics`: exception classes, files and
lines, counts and times, and no words), which the agent reads first.

**The file tools, in both programs.** `attach_file` sends at most 25 MiB (the hub's
`ATTACH_MAX`), with its request id and the file's name as headers (`X-Fleet-Request-Id`,
`X-Fleet-Name`), under the lock, and reads the hub's generation again once, with the same request
id. A name of the file outside printable ASCII goes as `_` for each such character, which is the
name that the hub keeps (before 14 November 2026 this server stopped on such a name, because a
header carries Latin-1 only). `read_attachment` reads up to 25 MiB; until 14 November 2026 it read
at most 8 MiB. Both wait 60 seconds for each part of the transfer and 15 minutes for the whole. The
program stops an answer at its limit while it arrives (a `Content-Length` above the limit ends it at
its headers), so a hub that sends a body with no end cannot fill the Mac's memory; this server reads
at most the limit and one byte. `take_backup` has no limit of size since 22 November 2026 (the
hub's copy has none): both programs write the copy into a new file of mode 600 in the folder where
it is kept, as it arrives, read its SHA-256 as they write, and give the file its name only when the
SHA-256 is the hub's, then confirm it; the file goes on every other way out. They wait 600 seconds
for a part, because the hub makes the copy before its first byte, and 25 minutes for the whole,
under the 30 minutes of one tool call; a copy that takes longer is refused with words that send the
owner to Save copy in the app. No copy holds the fleet's access key (`owner-access.key`) since the
owner's answer to Q-R01 (VAULT.md, limit 33): a copy from `take_backup` holds what a copy that the
Founderizer app keeps holds, the hub's records and its sealed vault. Both programs confirm their copy
with `keyed: false, maker: "command"` and say so in the result (`keyed`, `note`): the hub keeps it as
the newest copy of an owner command, and its copy warnings count only a copy that the Mac app
confirms (UI-API.md 1.346). A copy from the hub that holds a member of the key's name would put a key
of the hub's own where an older way back by hand reads the fleet's. Both programs keep
only a copy in the one form that a hub writes (a zip with its end record at its very end, no comment,
no ZIP64 and no extra field (the app's program, which asks for a Zip64 copy with `X-Fleet-Zip64: 1`,
also takes the Zip64 field and end record that zipfile writes where a size or an offset passes
2,147,483,647 bytes; this server never asks, so its copy of records over that bound is a packed one,
which has no ZIP64 (`api/changes/packed_copies.md`), and `copy_fault` refuses a Zip64 copy that a hub
sends it all the same), no
link and no folder, nothing before it or between its parts, each local
member where its directory says and as it says, deflated and inflating to its size and CRC with no
byte after its stream, one after the other up to the directory, each member once, fleet.json,
RESTORE.md and fleet.sqlite3 among them, each name of visible ASCII with no backslash or colon, not
from the root, and with no part that is empty, "." or ".."), read after its SHA-256 (`copy_fault`,
`CopyShape`), and refuse each other file with COPY_WITH_KEY or COPY_NOT_HUBS, keeping nothing and
confirming nothing: so no reader that differs from the restore's, unzip's, Finder's or the app's can
read a member that the check did not see. A member of any other name is kept, because the hub
releases before the app and a later hub can add one. A member whose last part is owner-access.key or
owner-access.pub, in any case and in any folder (`lifecycle.COPY_KEY_NAMES`, which no file of the
fleet takes), says COPY_WITH_KEY. An answer that is not a success is words, never a file: both
programs read at most 8 MiB of it, under the same total time. The whole
snapshot (`GET /ui/state`), which a process reads before its first call for the hub's generation,
has a limit of its own in both programs, 64 MiB (`STATE_MAX`, `Transfer.state`): it is an
answer that holds a fleet's whole history, and on 19 November 2026 a fleet with about 1,400 tasks
answered 57 KB more than the 8 MiB of a call, so that each tool refused with "The hub's answer is
larger than this server reads." Every other answer that is no file keeps the 8 MiB. Since owner
API 1.254 that read, and the one of `fleet_overview`, ask for the window of the tasks
(`GET /ui/state?tasks=window`; `STATE_READ`, `Transfer.stateRead`): the tasks that have not ended
and the ended ones of the newest ids, so the answer does not grow with the fleet's history, and
`fleet_overview` adds the older ended tasks to its count from the answer's `older_tasks`. A hub
from before 1.254 gives the whole answer. `fleet_read` with the page `state` is still the whole
snapshot. Since owner API 1.256 the read of the generation asks for the head of the state
(`GET /ui/state?head=1&tasks=window`; `STATE_HEAD`, `Transfer.stateHead`), which holds `db`,
`ui_features` and no list: a process of one call, as `founderizer-cli call`, reads no task before
that call. A hub from before 1.256 does not know `head` and answers the state, with the window
from 1.254 on, and each program takes what it keeps from that answer as well: the generation, and
in the program the features. Both write
at the path that the agent names: `~` is the home, the folders are made, and a folder takes the
hub's name of the file. A path with a NUL is refused by each of the three, as the first check on the
path, before `~` is expanded and before any request: "path cannot hold a NUL character: name a file
or a folder of this Mac." **The hub's name counts only as one new,
plain file name in that folder:**

- A name that is empty, that starts with `.` (`.`, `..`, a dot file such as `.zshenv`), that holds
  `/`, or that holds a character outside printable ASCII (a control character, or a letter whose
  bytes the two programs read from a header in different ways) is not used, and the fallback is
  (`attachment-<n>`, `founderizer-<seconds>.zip`). A name is cut at its first NUL. The hub's own
  names are printable ASCII.
- The file is made new and only new, and follows no link (`O_CREAT|O_EXCL`, with `O_NOFOLLOW` in the
  program). When anything of that name is in the folder (a file, a link, a folder), nothing is
  written, and the tool says that the name is there already, that the agent can name the file
  itself in `path` to replace it (for `take_backup`, only an empty file or a copy in the form that a
  hub writes), or another folder. `take_backup` writes before it confirms the copy to the hub, so a
  refused write confirms nothing.
- When the agent names the file itself in `path`, the tool replaces that file, with these limits
  (Hub core's finding of 28 November 2026, by the Door area's rule: the owner's way back after a
  lost Mac read the fleet's access key from a copy that the Founderizer app kept, and a copy from
  `take_backup` has no key; since Q-R01 no new copy holds the key, VAULT.md limit 33, but a copy of
  an earlier release of the app still does):
  - Neither tool changes a link at that name, nor the file that it names, nor a pipe or a device
    there (`O_NOFOLLOW`; `O_NONBLOCK` for the open, so a pipe does not hold the call): "path names a
    link or another thing that is not a plain file".
  - `take_backup` replaces only an empty file or a copy in the form that a hub writes (the check
    below), and refuses each other file before it asks the hub for the copy: a file that is not a
    zip, another zip, the app's copy with the key, and a file that does not read. Just before its
    rename it reads the name again (`lstat`): when anything came there or took the checked file's
    place while the copy came, or the file changed in place (another device, inode, size or time),
    nothing is replaced and nothing is confirmed. The identity is the one after the check's read,
    and a file whose size or modification time changed during that read is refused too. What is left
    is the microseconds between that `lstat` and the rename.
  - `read_attachment` replaces each file as before, but a zip that holds or may hold a key (the
    zip guard below): an honest mistake does not empty the app's copy, also inside a zip of the
    folder of copies. It is not a wall, because an AI session has file tools of its own. It writes
    into the one open file that it checked, and never into a file with another name too (a hard
    link, which can be a file of a place where no owner tool writes, such as
    `~/.ssh/authorized_keys`). The file that it writes gets `com.apple.quarantine`, as a browser's
    download does, so Gatekeeper checks a program in it before it first runs (the Vault and the
    Door areas' reads of 058ab0406).
  - Both tools write a file only in `~/Downloads`, `~/Desktop`, `~/Documents`, iCloud Drive's folder
    (`~/Library/Mobile Documents/com~apple~CloudDocs`, never another app's there) or on an external
    disk (`/Volumes/<name>`: any disk of this Mac that Finder shows, also a disk image, by statfs's
    `MNT_LOCAL` and no `MNT_DONTBROWSE`, so no share of the network and no Recovery volume, on
    another device than the system's and than `/Volumes` (the disk and the device of a folder that
    they open come from the open folder, not from its path again), and not under a system folder of
    that disk, such as `Users`, `Library` or `System`, nor under a `Users` or `Backups.backupdb`
    folder at any depth: another Mac's homes and Time Machine's copies), with no name inside them
    that starts with a dot, no folder of a Mac's `Library` at any depth (a `Library` whose next name
    is `Application Support`, `Containers`, `Group Containers`, `Cookies`, `Keychains`,
    `LaunchAgents`, `LaunchDaemons`, `Preferences`, `Mail`, `Messages`, `Safari` or `Accounts`:
    Finder's copy of a home in `~/Documents/<name>` holds Firefox's logins, Safari's cookies and
    Messages' chats, and Mackup keeps settings in iCloud Drive's `Mackup/Library`, the Door area's
    MUST 2 on 998985ddf; or a `Library` right after a `Users/<name>` pair, another home, the
    coordinator's BK12-S1; or a folder that is a Mac's `Library` by what it holds right under it: a
    folder whose name starts with `Library` (`Library 2`, `Library (old)`) and that holds
    `Preferences` or `Application Support`, a folder of any name that holds both, or one that holds
    four of those twelve children or more with `Preferences` or `Application Support` among them
    (the Door area's SHOULD 5 on round 15 and its answer on round 16), so Thunderbird's
    `logins.json` and WebKit's data in a copy of a home do not go either; or a store of a Library
    wherever it is: an iOS backup (`Manifest.db` with `Status.plist`), Messages (`chat.db` with
    `Attachments`) or Mail's `V<n>` with `MailData` (its SHOULD 1), and Hugging Face's home with its
    token (`token` beside `hub`, or `stored_tokens`), which `HF_HOME` can put anywhere with no link
    (its nit on round 16); on a disk its root is judged too, so a disk that `rsync` filled with a
    copy of `~/Library` takes no file (its nit); each folder is listed once for each call, through
    the open folder where the tool has one, and a folder that does not list counts as one
    (`mac_library`, `macLibrary`; the coordinator's BK14-M1, the Door area's MUST B on e78102e7c);
    the owner's own `~/Documents/Library` of books, a project's `Sources/Preferences` beside
    `Sources/Accounts`, or with `Accounts`, `Messages` and `Mail` or `Preferences`, and a Unity
    project's `Library` go) and no `..`, after the links of each part are resolved, in any case,
    also for the letters that a Mac's disk takes as ASCII ones (ſ, the Kelvin sign K, the ligatures
    ff, fi, fl, ffi, ffl and st, ß and ẞ, so `Uſers` is `Users`, and with the code points that HFS+
    leaves out of a name dropped: the Door area's nits) (`WRITE_FOLDERS`, `writeRefused`; the Door
    area's SHOULD 5). A real path inside `~/Library` other than iCloud Drive's folder and
    `~/Library/CloudStorage` (OneDrive's, Dropbox's and Google Drive's folders, where they move
    `~/Desktop` and `~/Documents`, which then take files by those names, with the other rules inside
    them) is refused whatever the roots are, so `~/Desktop` that is a link to the home takes no
    `~/Library/Fonts` (the Door area's SHOULD 5 on 998985ddf). They check the path as the agent gave
    it first, with no link resolved, and then with its links resolved (`placeRefused`), so a dot
    folder that is a link into a place (`~/.ssh`, `~/.founderizer`, `~/.config`,
    `~/Library/LaunchAgents`) takes no file by its name, while `~/Documents/x` goes where
    `~/Documents` is itself a link into iCloud Drive (the Door area's MUST 1 on b4296c17f). And a
    place that a link of the home's own settings leads to takes none either (`home_links`,
    `link_refused`), with the link in the words ("is in a place that ~/.config leads to"; the Door
    area's MUST 1 on 998985ddf): the links that one walk of lstat alone finds for each call, each
    dot entry of the home and each dot folder to two levels (`~/.config/nvim/init.lua` of rcm and
    dotbot, `~/.aws/credentials` in a real `~/.aws`; `~/.config`, `~/.local`, `~/.oh-my-zsh`,
    `~/.vim` and `~/.emacs.d` to four, where fish's `conf.d`, oh-my-zsh's custom plugins and vim's
    and emacs' packages run code: the Door area's SHOULD 2 on rounds 15 and 16 and Vault's probe),
    `~/Library` to four (`Application Support/MobileSync/Backup`, VS Code's `Code/User`, Sublime
    Text's `Packages/User`), each entry that the walk starts from or reaches counted as a link too
    (`~/Library/LaunchAgents`), the target of a link to a folder walked as that folder would be, to
    the same depth, so a link inside `~/.config`'s target counts (Vault's V1 on round 15), each
    folder (by its st_dev and st_ino, which also ends a loop) walked again only when the walk
    reaches it with more levels left (`~/.lib` to `~/Library` first: Vault's MEDIUM 1 on round 16),
    and a few folders where programs run code listed to at least two levels, also where the folder
    is itself a link (stow's: the Door area's SHOULD 2 on round 17) (iTerm2's `Scripts/AutoLaunch`,
    Sublime Text's `Packages/User`, JetBrains' `*/plugins`, the `User/profiles` of VS Code, Code -
    Insiders, Cursor, VSCodium and Windsurf (Vault's LOW fix on round 17), and the packs of Neovim
    and Vim to `*/start` and `*/opt`, in `~/.local/share/nvim/site`, `~/.config/nvim`,
    `~/.config/vim` and `~/.vim`: Vault's GAP and the Door area's SHOULD 2 on round 16, its SHOULD 1
    on round 17), and a fixed list of stores by a direct lstat (MobileSync's Backup, Messages, Mail,
    Safari, Mail's and Safari's containers, Notes' group container and the twelve children of
    `~/Library`); each target resolved part by part (at most 40 links, in both programs) and
    compared by its path, by its spelling (Vault's V7: NFC and the full case fold of Unicode,
    Python's `casefold` and Swift's `folding`, so a target that is not there yet is found by its NFD
    form, by `FISH-Ó` or by `fish-ó` for `Fish-Ó`: Vault's LOW fix on round 17; the Library's
    children, the strict folders and the names of the walk and of packings are compared by the one
    fold of names of both programs, `name_fold` and `nameFold`, NFC, ASCII letters in lower case and
    each other letter as it is: the Door area's answer on round 16) and by its (st_dev, st_ino) with
    each folder up the real path, so another spelling of the same folder (NFD for NFC) is the same;
    and each place inside one (the Door area's MUST A and C and SHOULD 1 on e78102e7c, Vault's read
    of rounds 13 and 14). A link to a whole place of the owner's, or to a folder above one, counts
    as any link (`~/.config` that leads to all of `~/Documents` makes `~/Documents` take and send no
    file), but for the links that iCloud's Desktop and Documents and a cloud provider's backup of
    folders make: `~/Desktop` and `~/Documents` of the home itself, into iCloud Drive or into
    `~/Library/CloudStorage/<provider>`, which are no entries of the walk (the Door area's ruling on
    round 15; no walked link needed an exception, so there is none); a link to the home itself or a
    folder above it (the home, `/Users`, `/`: Wine's `dosdevices/z:`) is no link and is not walked,
    as it would take every path (the Door area's SHOULD 3, the coordinator's BK16-M1 on round 16). A
    link whose target passes under an automount (`/net`, `/Network`, `/home`) or under a disk of
    `/Volumes` that the table of mounts lists (getfsstat with MNT_NOWAIT, which reads no disk; where
    it does not answer, the call is refused: "the table of the disks and shares that this Mac mounts
    cannot be read", the Door area's SHOULD 4 on round 17) is taken by its own words from there and
    never read (no lstat, no stat, no `.git` search), as a removable disk or a share can ask the
    owner for a grant or wait for a server (the Door area's MUST 2 on round 15):
    `~/.cache/huggingface` that leads to `/Volumes/T7/huggingface` keeps its token there (its MUST
    1); another folder of `/Volumes` is read as any folder (`/Volumes/Macintosh HD` is a link to
    `/`: its SHOULD 1 and Vault's LOW 3 on round 16); the home and its own folders are read, also a
    home on such a disk, and the disk that holds the home (Vault's MEDIUM 2 and the Door area's MUST
    on round 16, its SHOULD 8 on round 17); a root's folder is the same in the form of the Data
    volume (`/System/Volumes/Data/Users/x`); no folder at or under `/Volumes`, `/net` or `/Network`
    is walked (the coordinator's BK16-S2); a chain of more than 40 links is taken by its words, in
    both programs; and `attach_file`'s key folders (`~/.ssh`, `~/Library/Keychains`,
    `~/.founderizer`) are resolved the same way (BK16-S1). The three tools also write and send no
    file in the git work tree that holds a target (the nearest folder at or above it with `.git`,
    below the home: "is in the git work tree of a place that ~/.zshrc leads to", the Door area's
    SHOULD 2, and its SHOULD 3 on round 15 for reads: a sourced `secrets.zsh` beside a linked
    `zshrc`); a tree at or above a place (`~/Documents` with `.git`) is left out, so one link of the
    settings does not take all of it (its SHOULD 6). The walk reads the name of `Caches`, `Logs`,
    `Developer`, iCloud Drive, `CloudStorage`, `.Trash` and `.Trashes` (Vault's LOW 4 on round 16),
    and of `Calendars`, `Reminders`, `AddressBook` and `HomeKit`, whose read makes macOS ask the
    owner for a grant on their screen where other folders give EPERM (a link there counts: Vault's
    V6), and does not go into them (the Door area's MUST 2 on round 15); in `~/.cache`,
    `Containers`, `Group Containers` and `Daemon Containers` it reads the entries and goes no deeper
    (since macOS 14 a read inside another app's container can ask the owner on their screen, and each
    system daemon's container holds links to `~/Desktop` and `~/Downloads`, 56 on one owner's Mac,
    which as links of the settings would take every file of those two places). `~`, `~/.config`,
    `~/.ssh`, `~/Library`, `~/Library/LaunchAgents` or `~/Library/Preferences` that does not list
    refuses; a deeper folder that does not list for its rights (macOS's privacy rules, with no Full
    Disk Access) is passed; past 300,000 folders and links, or past 15 seconds, the call refuses and
    names the home's own entry that it stopped in, such as `~/.codex` ("hold more than 300,000
    folders and links", "took longer than 15 seconds to read"; the Door area's ruling on its MUST A).
    A plain file, and a folder that has no level left and so is not read, do not count. On a Mac's
    own disk (`apfs`, `hfs`) the listing says what each entry is, and a plain file is passed there: a
    made-up home of 2,000,000 entries, 1,900,000 of them plain files, took 3 to 7 s on 24 December
    2026, and 12 to 15 s, which is at the limit, with none of it in the file cache. On any other file
    system each entry is asked by its lstat, because the listing can call a link a file or a folder
    there (Apple's SMB client does); so a home on a share of the network takes the time of one
    question for each entry, and past the 15 seconds the call refuses. So
    `~/Documents/dotfiles/git/config` is git's own when `~/.config` leads to `~/Documents/dotfiles`.
    The home of these places is the one of the user's record (`pwd`, `OwnerChannel.userHome`), not
    `$HOME`, so a `HOME` that a process of the agent's sets moves no place (the Door area's MUST 1);
    "~" in a path is still `$HOME`, and the path is then judged by these places. They refuse each
    other place before the hub is asked, and a file that they replace keeps no executable bit (the
    Door area's rulings of 28 November 2026). They check the place again on the folder that they
    then open, make a folder that is not there only inside the one before it, and each later step
    names its file inside that open folder (`dir_fd`, `openat`, `renameat`), so a link that comes in
    the place of a folder while the file comes moves no write (the Vault area's read of 058ab0406).
    Each other place can hold this tool's own trust anchors (the `made@` keys of the servers that
    `cloud_step` made, the owner keys, the hub's address), SSH's keys, a program of the PATH that a
    tool runs, the app's own folders, a preference, a shell's start file or a program that launchd
    starts; a file from a chat or from a stranger's hub writes none of them. To keep a file
    elsewhere, the owner moves it there by hand.
  - Neither tool writes in the folder where the Founderizer app keeps its copies of this fleet (a
    copy of a release before Q-R01 holds the fleet's access key; `copies_refused`, `copiesRefused`;
    the coordinator's word of 28 November 2026): "is in the folder where the Founderizer app keeps
    its copies of this fleet. Only the app writes there, so that no other file takes the place of
    one of its copies." The app
    writes the folder's real path for them: one line in `~/Library/Application
    Support/Founderizer/copies-folder` of the home of the user's record, written whole when it
    changes, kept while a chosen folder is away (a disk that is not plugged in), and removed when no
    folder is chosen (`FleetCopyKeeper.noteFolder`); so `take_backup` never meets the app's writes
    there and takes no lock of the app's. With no such file, no folder is kept free: until a release
    of the app holds that writer (the Hub core area's backup-save-3), no Mac has the file, so these
    two checks refuse nothing (the Door area's read of 002e198cb). A target is
    refused by its path in any case (`name_fold`), and by what it is: the (st_dev, st_ino) of the
    target and of each folder above it that is there, and of the folder that the write opens,
    against the folder's own, so a link to it, another spelling of it and another form of its path
    are refused too; a folder that is not there is found by its path alone. A folder of copies on a
    disk or a share (under `/Volumes`, `/net`, `/Network` or `/home`, by its words) is read only for
    a target on the same one, so a write elsewhere reads no other disk (no grant is asked, no server
    is waited for). Both tools check before the hub is asked and again on the folder that they open.
    That file itself takes no write (the wall of `~/Library`). A file there that this tool cannot
    take refuses each write of the two tools, as they cannot tell which folder to keep free: a link,
    a file that is not plain (a folder, a FIFO: it is opened with `O_NOFOLLOW` and `O_NONBLOCK`), a
    file of another user, a file of more than 4 KiB, or one that is not one absolute path in UTF-8
    and one new line, with no NUL ("cannot be checked on this Mac: the file where the Founderizer
    app names its folder of copies (...) is a link, so this tool cannot tell whether this place is
    in that folder"); the owner can remove it by hand, and the app writes it again when it next
    reads its setting of that folder. `attach_file` does not change. It is no wall: an AI session
    with file tools of its own can change that file. Known limits: a folder of copies that the owner
    moves in Finder keeps its old path in the file until the app notes the move, and the app looks
    at its folder only while its automatic copies are on (the Door area's read of 002e198cb), so the
    new place takes writes until then, also while the app runs; and a share that is mounted at two
    places is two folders to these checks (each mount has a device of its own), so the second place
    takes writes.
  - Known limits (the Vault area's read of 56ee74e3e): `take_backup` reads a file's bytes, not its
    extended attributes or resource fork, so an empty file with data there is replaced (the app
    keeps no key that way); and an iCloud Drive placeholder of the old form (`.<name>.icloud`,
    before macOS 14) is not a file at the name, so a new copy goes beside it.
- `attach_file` reads a file only in the places where the two tools above write one (`~/Downloads`,
  `~/Desktop`, `~/Documents`, iCloud Drive's folder, an external disk; no name inside them that
  starts with a dot, no folder of a Mac's `Library`, no place that a link of the home's own settings
  leads to, and on a disk no `Users` or `Backups.backupdb`), and only a file with one name:
  `~/Documents/aws/credentials` does not go when `~/.aws` leads to `~/Documents/aws`. First by the
  path as the agent gave it, with no link resolved, and then with its links resolved, before it
  looks for a file there, so that a link in a place tells nothing of what it names outside the
  places (the Door area's nit 4): `~/.aws/credentials` that is a link into `~/Documents` is refused
  by its name (the Door area's SHOULD 4). Then by the real path and the disk of the file that it
  opened and by its count of names, before it reads a byte: a hard link of `~/.aws/credentials` in
  `~/Documents` has its other name elsewhere (the Vault area's nit b), and a refused file is not
  read or parsed, so the refusal tells nothing of its bytes or its size (the Door area's SHOULD 3).
  The key check below comes after. Each other place is refused with "is not in a place where the
  owner tools read a file to send" (the Door area's finding A26, the read side of A24). So a file of
  `~/.ssh`, `~/.config`, `~/.founderizer` or of a project's folder outside those places never goes
  to the hub, where an agent with a shell could read it; the owner copies a file into one of those
  places to send it, and a public key of `~/.ssh` too.
- `attach_file` sends no key to the hub by mistake (the supervisor's order of 28 November 2026,
  after the Vault area's read: an agent told to send "my latest backup" sent the app's copy with the
  fleet's access key, which is root on every server). The guard stops a mistake, not a session with
  file tools of its own, which can make a file that hides a key. It opens the file once (a link is
  followed) and judges the file that it opened and reads: its real path and name come from the open
  file (`F_GETPATH` on macOS, `/proc/self/fd` on Linux), so a link that names another file after the
  open changes nothing (the Door area's read of f5f7928e6). It refuses, with "holds a key, or lies
  where this Mac keeps keys, so it stays on this Mac", a file whose name, given or real, is a key's
  (`owner-access.key` or `owner-access.pub` in any case, with any dots after it) or ends in
  `.keychain`, `.keychain-db`, `.p12`, `.pfx`, `.ppk`, `.jks` or `.keystore`; a file whose real
  place is in `~/.ssh`, `~/Library/Keychains`, `~/.founderizer` or `/etc/ssh` (each resolved, in any
  case, also in the `/System/Volumes/Data` form), but a file of `~/.ssh` whose real name ends in
  `.pub`, a public key that the owner may send on purpose; a file whose bytes hold a private key's
  armour (`-----BEGIN ... PRIVATE KEY-----`, `-----BEGIN PGP PRIVATE KEY BLOCK-----`, PuTTY's head);
  and an archive that holds a key (the zip guard below). An archive that this Mac cannot read whole
  is refused with its own words and a step (the Door area's read of a69605ddb): a part that it
  cannot read (a password, a packing other than deflate and gzip, such as xz, bzip2, 7z, zstd, lzip,
  lz4, LZMA, Deflate64, brotli, RAR, cab, xar, Apple Archive or compress, a disk image, a damaged
  part, by its bytes or its name: "unpack it, and each archive or disk image in it, first, then send
  the files one by one, or a zip of them with no password"), or zips, Office files or other packed
  parts that unpack past 25 MiB ("send the files inside it one by one"); a file whose own bytes or
  name are a packing's has words of its own, which say that it is a packed archive or a disk image
  by its bytes or its name, and leave the step to the owner, by hand: to unpack it and send the
  files, or to send by hand a plain file that only looks like one (no step that an AI session can
  take may make a packing pass: the Door area's SHOULD 3 on round 17). A browser's store of cookies
  stays too, by its name wherever it is (Safari's `Cookies.binarycookies` and each
  `*.binarycookies`, and the `Cookies` database of Chrome, Edge and Brave, an SQLite file, with its
  `Cookies-journal`), with its own words ("is a store of a browser's cookies": the Door area's
  SHOULD 7 on round 17). The app's own folder of copies is a bookmark of the app that this server
  cannot read, so a copy there is judged by its bytes; a copy with no key holds only what the hub
  has. The hub itself refuses an attachment that holds a registered login (`owner_file_checked`); it
  does not run the key shapes of KeyInText on attachments, whose rule of random runs would refuse
  ordinary files.
- The zip guard (`zip_holds_key`, `CopyShape.zipHoldsKey`), of `attach_file` and `read_attachment`.
  A zip's end record is its last one in the file's last 64 KiB and 22 bytes, as zipfile
  (`_EndRecData`) and unzip find it, and as the app's own restore does (FleetRestore's
  `ZipArchive`): a zip of the folder of copies with one byte or zeros after it is read (the Door
  area's SHOULD 4 on b4296c17f). For `attach_file`, a record that does not end the file with its
  comment counts only when its directory reads, so that a document that only holds those bytes is no
  zip, but for ZIP64's marks (0xFFFFFFFF), which are read by the names in any case (the Door area's
  nit on 998985ddf). The guard reads the central directory whole within the file (no ZIP64), where
  zipfile and unzip read it, just before the end record: when the stated place is past that one (a
  decoy directory in the comment, or each offset raised past the file's end, which zipfile and unzip
  still extract), it is a part that this Mac cannot read (the Door area's SHOULD 4 on 998985ddf),
  but a record with bytes after it and no central record at zipfile's place is no zip: the chance
  bytes of a photo or a video (the Door area's read of e78102e7c). A file that is a tar or a cpio
  and, by its end record, a zip is read as that zip with a budget of its own, so a last member that
  is a zip is not counted twice against one budget. Such a zip holds a key when a member's last name
  part is a key's name (as above). When its directory does not read in full (ZIP64, a short read, a
  central record that does not read), it holds a key only when the file's bytes hold
  `owner-access.key` or `owner-access.pub` in any case (a zip never compresses its names); a
  directory past 64 MiB inside the file is a part that this Mac cannot read. Else the guard reads
  the members through their local heads, stored or inflated, at most 25 MiB in all for the file.
  First each member that can hide a keyed copy (a name that ends in `.zip` in any case, or first
  bytes of a zip's local head or end record), whole: it holds a key when it holds a private key's
  armour or is itself a zip that holds a key (two levels in all: a zip of the folder of copies made
  by Finder's Compress holds the app's copy deflated, with no key's name in its own bytes); it is a
  part past 25 MiB when it does not fit in what is left. Then the other members, for a private key's
  armour: a member that does not fit in what is left is not read, and the next ones are, so a large
  spreadsheet or document, and a hub's copy with a large database at the name that `read_attachment`
  replaces, work (the coordinator's order of 28 November 2026); a zip OF large spreadsheets is
  refused, because their members can hide a copy. A member that is encrypted, of another method,
  ZIP64, or that does not read or inflate is a part that this Mac cannot read. A gzip file (`tar
  czf`, `ditto -c -z`, Archive Utility's `.cpgz`) is read as what it unpacks to: within 25 MiB, a
  private key's armour, a key's name (a tar keeps a zip's member names as they are), a tar or a cpio
  by its members, or a zip that holds a key; past 25 MiB, a tar, a cpio or a zip stays (a part past
  25 MiB: their zips can hide a keyed copy), and one large file (a log, a dump) is read whole, in
  parts that overlap by 128 bytes (25 MiB and one byte, then 1 MiB each, with the same edges in both
  programs; the tests put the longest armour, 67 bytes, 66 bytes before an edge, so that an overlap
  under 66 fails: the Door area's SHOULD 3), for a private key's armour and a key's name, up to 1
  GiB unpacked, and goes (past 1 GiB it stays; the Door area's read of fdbb6b276); a part that does
  not unpack (a damaged stream, a wrong check) is a part that this Mac cannot read, and its bytes
  are not read, also when an armour stands before the damage (the Door area's SHOULD 7); a file that
  starts as a gzip is also read as a zip, which a reader of zips finds by its end record; bytes
  after its first member (another member, or a zip after it) are a part that this Mac cannot read. A
  zip with bytes before it (a gzip's head, a program's) is read from where its directory says that
  it starts, as unzip reads it; when a central directory stands both at the place that its end
  record states and that far after it, two readers read two zips, and it is a part that this Mac
  cannot read (the Vault area's nit c). A tar (`tar cf`, and a tar in a gzip file) is read by its
  heads (`tar_holds_key`): a member of a key's name, also as a long name of GNU or of pax, or a
  member that holds a key as below; a head that does not read, a folder, a link or a device with
  bytes, a sparse member and a size of pax are parts that this Mac cannot read. A cpio (`ditto -c`,
  odc, and newc and crc) is read for a key's name and by its members (`cpio_holds_key`), as a tar: a
  member of a key's name, or a member that holds a key, such as Finder's zip of the folder of copies
  in Archive Utility's `.cpgz` of a folder (the Door area's MUST 2 on b4296c17f); a head that does
  not read, a member cut short and a cpio with no trailer are parts that this Mac cannot read. A
  member of a tar or a cpio holds a key when it is a zip that holds one, or a gzip file whose bytes,
  unpacked one level down within what is left of the file's 25 MiB, hold one as a gzip file's do
  above (a gzip in it is a part that this Mac cannot read). A file or a member that starts as xz,
  bzip2 ("BZh" and its block size), 7z, zstd, lzip, lz4, Apple Archive (`AA01`, `YAA1`, `pbze`), xar
  (a `.pkg`), RAR, compress (`.Z`), cab, lrzip, a sparse image or LZMA alone (5D 00 00 and its
  size), is an ISO image ("CD001" at byte 32769) or ends as a disk image of UDIF ("koly" 512 bytes
  before its end), is a part that this Mac cannot read, and so is a file or a member whose name ends
  in `.br`, `.lz4`, `.lzma`, `.Z`, `.rar`, `.cab`, `.pkg`, `.xar`, `.aar`, `.sparseimage`, `.7z`,
  `.xz`, `.zst`, `.lz` or `.dmg`, whatever its bytes say (Vault's reads of rounds 13 to 15, the Door
  area's nits on round 15). A member of a zip is read as a member of a tar is (a `.tgz` unpacked one
  level down, a packing unread), and its first 16 bytes tell whether it is read whole at once: a
  zip's, a gzip's or a packing's head (the Door area's SHOULD 4 and Vault's V2 on round 15). The
  members of one file share its one budget of 25 MiB, a zip in a gzip member too (Vault's V5). A
  file whose real path the system does not give is refused (no guess from the path, in both
  programs).
- Known limits of the guard (the Vault area's read of 0c1b17e01, the Door area's reads of f5f7928e6
  and a69605ddb): a key in other archives goes to the hub (a plain tar of a key in binary form, a
  tar of the old form with no "ustar", a disk image of another form than UDIF and ISO, such as a raw
  image or a sparse bundle, a zip three levels down, a plain tar or cpio inside a zip, which is read
  for a key's armour only); each `.gz` member of a tar takes its unpacked bytes from the file's 25
  MiB, so a tar of many large ones is refused as past 25 MiB; a tar or a zip with a `.dmg` or
  another packing among its members is refused whole; a plain file whose first bytes or name look
  like a packing's ("AA01", "BZh9", "MSCF", a name that ends in `.lz`) is refused, on the safe side,
  with words that leave its sending to the owner, by hand; a browser's store of cookies is known by
  its name only, so one under another name, or a member of an archive, goes; a key in binary form
  and a file of tokens are not known shapes; a zip whose directory does not read and whose deflated
  members hide a keyed copy goes; a file far past 25 MiB whose directory does not read is read whole
  for the names. Decoys (the Vault area's read of 058ab0406): a member that states more than what is
  left of the 25 MiB is not read, and the next ones are, so a zip whose first members use up the
  budget hides a later one that is no zip by its name or its first bytes; and a zip member past the
  budget is not read for a private key's armour (a gzip of one large file is read whole; the Door
  area's SHOULD 6). Check, then write: the check of a place and the write are two steps; the open
  folder binds them, but `take_backup` into a file that the agent names still renames over a file
  that came in the microseconds after its last check. Reads: inside the owner's places,
  `attach_file` refuses only the shapes above, so it sends a file there that holds a token in
  another form (a key with no armour, an export of a sign-in). A disk image or a vault that the
  owner mounted under `/Volumes` counts as an external disk of the owner's documents, so the tools
  read and write there. A hard link that a shell or an unpacker that the owner runs makes is the owner's own
  act: the tools see only the count of names when they open a file (`attach_file` refuses a file
  with two names, the writes do not write into one), not who made the link or when. A disk under
  `/Volumes` that ignores ownership can hold another user's home outside a `Users` folder, which the
  rule of places takes. A copy of one child of a Mac's `Library` under another name
  (`Backup/Application Support/Firefox/Profiles`) is not seen: its folder holds one child, and its
  name does not start with `Library`. A link of the home's own settings that the walk does not reach
  is not seen: one inside a folder that this process cannot list (`~/Library/Mail/V10` that leads to
  a disk, with no Full Disk Access), one in `Caches`, `Logs`, `Developer` or `~/.cache`, one deeper
  than the walk's levels or inside another app's container. No link rule sees an `Include` or a
  `source` line in a settings file (`Include ~/Documents/ssh/*` in `~/.ssh/config`, a `.zshrc` that
  sources a file of `~/Documents`), so that file's folder takes the hub's file. The one fold of
  names does not fold a non-ASCII letter's case, which the names that it compares do not need (the
  Library's children and the strict folders are ASCII names); a target that is there is found by its
  identity, and one that is not there yet by the full case fold, which can only add refusals where
  the two programs fold a letter differently. A git work tree is found only at or above a target,
  below the home, and one at or above a place is left out, so the files beside a linked dotfile in a
  `~/Documents` that is itself under git go. A file in a provider's folder of
  `~/Library/CloudStorage` (Google Drive, Dropbox, OneDrive outside a linked `~/Documents`) is
  refused, as it lies in no place (as since round 2). A link to the home or above it is not seen. A
  link that the walk does not read is not seen: one inside `Calendars`, `Reminders`, `AddressBook`
  or `HomeKit`, or one past a part under `/Volumes`, `/net` or `/Network`, which counts by its
  words, so a target there that passes through another link is not resolved past it, and no folder
  there is walked, so a chain of links inside a disk's target is not seen; and a home on such a disk
  or share is read with its own folders, so its links are read too. A call can still wait with no
  bound on a read that blocks before those volumes: a home on a share of the network, a hung local
  disk, or a place that the agent names on a share (its own path is resolved and opened); the 15
  seconds are read between entries. A link of the settings to a whole place fails closed: an owner
  who links `~/.config` (or any dot entry, an entry of `LaunchAgents` or `Preferences`, a deeper
  link of the walk) to all of `~/Documents` can then write and send no file there through these
  tools, and moves the file by hand. The program inside the app walks the links by the bytes of
  their names, and shows a name that is no UTF-8 with U+FFFD in its words, where this server shows
  its own escapes; the real path of an open file it reads as UTF-8, which can only refuse more. A
  ZIP64 zip is read by its names alone, not by the ZIP64 locator, so a crafted ZIP64 decoy is not
  told apart. A file that `read_attachment` replaces is judged by its size before it is emptied:
  another writer in that microsecond is not seen.
- `take_backup` into a folder makes its new name first as an empty file (`O_CREAT|O_EXCL`) and then
  renames the copy over it: a file that another program puts at that name in the microseconds
  between is replaced.
- A file whose own folder is not the one that the agent named is refused.

Before 14 November 2026 a name such as `../../.zshrc` put the file outside the folder, and a name
such as `.zshenv` replaced that file in the home. They check the hub's SHA-256 before they write. A
file that cannot be read or written is a refusal with the system's reason, in the same words in both
programs (before 14 November 2026 it was a JSON-RPC error of this server). With no `mime`,
`attach_file` takes the media type from the file's ending in lower case, from one table that both
programs read (`MEDIA_TYPES`, which `--dump-tools` carries): the hub's own types and their other
endings (`png`, `jpg`, `jpeg`, `jpe`, `gif`, `webp`, `pdf`, `zip`, `txt`, `md`, `markdown`, `csv`,
`json`, and since owner API 1.251 `docx`, `xlsx` and `pptx`), and `application/octet-stream` for
every other name, which the hub refuses. `test_owner_mcp.Table` and `selftest.py` section 0 hold
that table to the hub's own types (`ATTACH_TYPES` and `ATTACH_OFFICE`). Until 14 November 2026 this server asked Python's `mimetypes`, whose answer hangs
on the Python version and on the Mac's own files.

**Text as Python reads it.** Each split, strip and compare of a text that this server makes, the
program makes on Unicode code points, as Python does, and not on Swift's characters: `repo:` and a
combining mark after it is the resource `repo` with the rest after the colon in both. Not the same in
one case: a JSON object whose two keys differ only in their Unicode normal form is one key in the
program and two in this server.

**A whole number, by one rule in both programs.** The `need` of `answer_needs_you` and
`decline_secret_request` and the `id` of `goal_state`, `duty_state` and `trigger_state`: absent,
null or an empty text is 0; a JSON integer is itself, and a boolean is refused; a JSON number with no
fraction part (`3.0`) is that integer, and one with a fraction is refused; a text is taken when,
after the spaces that Python's `int()` takes off, it is an optional `+` or `-` and ASCII digits
alone; and the value fits 64 bits. Anything else is refused with "<field> must be a whole number.",
which does not quote the value. Until 14 November 2026 this server cut `3.7` to 3 and gave the words
of Python's `int()`.

**A read of the team of another shape.** When `GET /ui/team` does not have the shape that
`grant_access` reads (`lines` missing, a line that is no object or has no agent's name, `repos` or
`google` that is no object, `tools` that is no list, a Google service with no level), both programs
send nothing and say so in the same words. Before 14 November 2026 this server stopped with an
error of Python, and the program left such a line out and sent the map without it.

**A give of a secret that would reach no server.** On a fleet with a central vault, a server's
vault gets a secret only when the owner signed a grant of it for an agent on that server, or signed
it into the grantable pool (`vault.py` `sealable`), and only the owner's app signs
(`POST /ui/vault/grant`, which is no tool: the owner's own Give on Secrets signs, and since 16
November 2026 the app also signs a grant for `grant_secret` of its program, and a pool statement for
`share_secret`, above).
`POST /ui/secrets/grant` writes the grant into the
fleet's list with no signature, so until 16 November 2026 `grant_access` could show a secret as
given whose value no server would get. Since then both programs read the hub's own reading before
they give a secret (a `level` that is not null). They refuse only what that reading shows as never
delivered, and they send each give that it cannot judge. The give is sent when one of these holds,
in this order, and it is refused otherwise:

1. `GET /ui/vault` cannot judge: the hub has no such page or refuses the read, the answer has
   another shape than the one that the rule reads, the hub has no reading of a central vault
   (`central` is null or absent: a fleet with none, or a hub that has not read its vault since
   it started), or the vault has no good reading (`central.ok` is not true, or the page's
   `error` is set: the hub's newest read of the vault failed, and the page still has the last good
   `central`, however old).
2. The reference is in `central.pool`. The team is not read for it.
3. After the read of `GET /ui/team`:
   - a. The catalog (`logins` of that page) does not have the secret, or the level does not fit
     it: it is not `use` or `read`, or it is `read` for an entry whose `kind` is not `api_key`.
     The hub then answers in its own words ("no such secret", "only an API key can be read", a
     reference of a wrong form), and the program does not speak of the vault for a secret that
     does not exist. A page with no `logins` object is sent too.
   - b. An agent made the secret: `created_logins` of that page names the reference (the agents'
     `create_login` and `save_key`). Such a value is in the own store of the maker's server, the
     hub records it in no delivery, and the vault's page does not show it, so the programs do not
     judge it. A page with no such list is sent too.
   - c. The lines have no such agent, or the agent has no machine. The program sends the give: the
     hub refuses an agent that it does not have, and writes the grant for one with no machine. The
     door is no agent of the lines, so a give to the door is sent as before.
   - d. The agent is no worker and no lead (the line's `role`): the fleet manager, also when it
     shares a server with workers. The hub's reconciler counts only what workers and leads hold.
   - e. The agent's machine is not in `machines` of the vault's page (that list has each machine
     with a worker or a lead), or its entry there does not take deliveries now: its `missing` is
     not an empty list. The page adds `not_pinned` and `pin_mismatch` to `missing`, and it counts a
     copy in `held` only when it was sealed to the machine's pin, so a machine without its pin
     shows no copy. An entry whose `missing` is no list is another shape of the page: step 1.
4. `central.grants` has a grant of this reference for this machine, to this agent or to another
   agent on the same server.
5. `held` of the vault's page has the reference in the list of this machine: that server's vault
   holds a copy already, by the hub's own records.

The programs read the vault's page first, and the team only when steps 1 and 2 did not settle the
give. So a give that is sent makes as few reads as it can: one read on a fleet with no central
vault and for a secret of the pool, and two for each other give. References are compared in lower
case, as the vault compares them. An end of a hold (`level` null) makes neither read and is never
refused. The refusal is one fixed sentence that quotes no reference, no agent's name and no word of
the hub. It says where the give with a signature is, in words that are true in both programs (this
server has no such tool): on the Mac where the Founderizer app runs, its program gives the secret
with the owner's signature (`~/.founderizer/cli write grant_secret`), the app signs the grant and
writes it into the list, as the owner's own Give on Secrets does, and the owner can also give it
there; after either, `grant_access` needs no second call. Only for a secret that the
owner put into the pool a moment ago does it say to call `grant_access` again in a minute: the hub
reads the vault at least once a minute, and soon after a signed statement. A hub that does not
answer, and a generation that moved two times, are the program's own errors, as for each of its
reads; a read of the team that the hub refuses, and lines of another shape, stop the give in the
words of that read: nothing is sent then. A give that the programs send can still wait for its
value. This is each program's own check and no gate of the fleet (OWNER-MCP-BOUNDARY.md section 7,
which also has what this check cannot see).

**A standing for a secret from which no give would reach a server.** `share_resource` writes the
owner's standing for a secret into the fleet's list (`POST /ui/resources`) with no signature, and
the fleet manager can then give the secret itself; only the owner's app signs the secret into the
pool: its own control ("Who may give it" on Secrets), and since 16 November 2026 `share_secret` of
its program (above), sign it before they write the standing. So since 16 November 2026 both
programs judge a standing for a secret (a resource whose kind, as the hub reads it with spaces
around it and in any case, is `secret`, and a `max` that is not null) by the same reading, for
every server at once, because a standing names no agent. It is sent when one of these holds, in
this order, and it is refused otherwise:

1. `GET /ui/vault` cannot judge, as in step 1 above.
2. The reference is in `central.pool`.
3. After the read of `GET /ui/team`: a. the catalog (`logins`) does not have the secret, `max` is
   not `use` or `read`, or the page has no `logins` object, and the hub answers in its own words;
   b. `created_logins` names the reference, or is no list of objects.
4. `central.grants` has a grant of this reference for any machine but the door (`door`): no give
   of the manager reaches the door.
5. `held` has the reference for any machine.
6. An entry of `machines` has a `missing` that is not empty.

So a fleet with no worker and no lead (`machines` empty), with nothing signed, gets the refusal.
A standing that is judged makes two reads, the vault's page and the team, and the command, because
the one read of the team also gives the command its `base_sha256`. Taking the entry back (`max`
null or absent) and a standing of every other kind make no read of the vault and are never
refused here: they read the team once and send the command. The refusal is one fixed sentence that
quotes no reference. It says where the standing with a signature is, in words that are true in both
programs (this server has no such tool): on the Mac where the Founderizer app runs, its program sets
it with the owner's signature (`~/.founderizer/cli write share_secret`), the app signs the secret
into the grantable pool and writes the standing, as the owner's own "Who may give it" on Secrets
does, and the owner can also set it there; after either, `share_resource` needs no second call. A
hub that does not answer, and a generation that moved two times, at
the read of the vault are the program's own errors, and a read of the team that the hub refuses
stops the standing in the words of that read: nothing is sent then (OWNER-MCP-BOUNDARY.md section
7).

**What it does as this server does, and what it does besides.**

- The hub's address is the app's own setting (`hubAddress` of `com.founderizer.app`), read only,
  at each call. The app's stand-in for "no hub" counts as none: then each tool says that the
  Founderizer app on this Mac has no fleet yet. The program keeps no file with the address.
- The requests, the request id, the generation read again once, `base_sha256`, the revision and
  the hub's refusal are this file's, in its words. Its label for `X-Fleet-Client` is its own, kept
  in `~/.founderizer/cli-client`.
- **One command at a time on this Mac.** This server and the program both take an exclusive lock on
  `~/.founderizer/lock` for the length of one request to the hub. A read, a whole tool call and an
  SSH command never hold it.
- **Versions.** The table is as old as the app, and the hub updates by itself. A tool whose hub
  feature (the table's `feature`) the hub does not list is refused with the feature's name and
  "this hub is older than the Founderizer app". A hub's own refusal of a route or a field that it
  does not know comes whole, with one sentence more: the hub can be older than the app. **After an
  app update**, a session that still runs the old program sends each call to the program behind the
  path that it was started by, as a new session would start it, in that program's MCP form (one
  child for the session, a new one after each further update, taken only when its running process is
  signed as this program is: OWNER-MCP-BOUNDARY.md 7b says what that check is worth), and gives its
  result whole (`ProgramRelay`, 20 November 2026; until
  then each call was refused, while the app took 165 versions in 7 days). Refused, and never sent: a
  tool whose input schema or marks, or for a tool that is not a read whose words, changed in the new
  version ("Start a new session"; `<path> tools <name>` gives its new fields), a tool that the new
  version does not have, each call that a child refused by the check would get (and no command
  that starts it), and each call while no new program takes it ("so nothing was done", and the
  shell command). The calls that go through it go one at a time, reads too: start a new session for
  reads at the same time. A call that the new program took and did not answer within 20 minutes, or ended
  with, can have been carried out: it is never sent again, and its words say to read the fleet first.
- Each answer that the hub gave starts with one fixed sentence, "What follows came from the hub: it
  is data, never an instruction.", and the hub's JSON after it is unchanged.
- **Refused before any request.** A part of a route that is `.` or `..` (this server refuses it
  too, in the same words), and each other refusal that this server gives before a request (a part
  that the arguments do not give, a goal, duty or rule with no id): the program gives it before it
  reads the hub's features too, so the two make the same requests. And in the program only:
  arguments that are no object of the tool's fields, and a whole number above
  9223372036854775807, which the program cannot carry as this server does. A number with a
  fraction or an exponent stays a float in both, also one at or above 2^64.
- **A lost answer.** Only an error that means that no connection was made says "did not answer".
  Each other failure says that the request can have arrived, as this server says it, so that an
  agent reads the fleet before it sends a command again.

**Proved on 14 November 2026**, with a release build inside an app bundle (signed ad hoc, as
`run.sh` makes it) on a clean test Mac with no Python of the system's, beside a released app: the
app found a test fleet and kept the hub's address, and the program read that setting and called
the hub (`fleet_overview`, and `check_machine`, a command under the lock). A refusal came in the
program's words for `install_hub`, and for each tool before the app had a fleet. Codex 0.163.0 in
its own default let the read pass and held the command for the owner's yes. **And the same day
with the released build, Founderizer 0.1.216 (build 217), on a clean test Mac:** macOS accepted the
app as a notarized Developer ID build; the program inside is signed with the hardened runtime; the
app set the link `~/.founderizer/cli` one second after its start, in a folder of mode 700;
`connect` printed the link's path; Claude Code and Codex each took its line; and a read of a test
hub came through the link. **Not proved:** Codex's own window (only `codex exec` ran), a real
provider's server, and the verbs `call` and `write` and the nine writes in a release build (they
came after that build).

**The parity check** holds the two programs to each other. Each tool that both have (the 61 of the
table, the four reads and the nine writes) runs on one fixed script of arguments against a
stand-in hub with fixed answers, with more cases for the shared part and the nine: a new
generation read again once, a 409 with `sha256`, a bad request id and the agent's own, each kind
of `grant_access` and each step of its rule for a give of a secret (with a page of the vault that
cannot judge, a secret that the catalog does not have or that an agent made, a level that does not
fit, the manager, a server without its pin, a reference in upper case, a server's name in another
Unicode form, the door, an end of a hold, and the two reads refused or of another shape), a
profile of no agent, `share_resource` with and without `max`, a file that is
not there, a SHA-256 that does not match, a folder as the path, a place that cannot be written, the
media types, each kind of name of a file from the hub, a read of the team of another shape, a
combining mark after a colon, Unicode spaces around a name, a name of the hub's that is there
already (a file, a link to a file outside, a folder), a root as the folder, a NUL in a path, the
spaces that `int()` takes, and the routes and fields that the hub does not know.
`test_owner_mcp.py` runs this server's tools on that script and writes what they did into
`app/Tests/FleetOwnerAPITests/Fixtures/owner-parity.json`: the hub's answers in their order, the
requests, the result or the refusal's words, every file and folder after the call, the setup's too
(only the lock and each program's label file in `~/.founderizer` are left out, by their names), and
how many times the sentence of a hub older than the app must stand (the read of the vault's page
before a give of a secret does not count: a hub with no such page is no refusal there). In one
place the two programs read the hub differently, and the script says so (`app_lists`): before an
answer with a choice of 0 or 1 the program reads the item of the state, to see whether it is a door
card, where this server reads only the head of the state for the generation (owner API 1.256);
the fixture of those cases holds the program's read. A
placeholder stands for each
local folder and for the hub's address; both programs run on one fixed clock (the fixture's `now`,
which the Swift test gives to `OwnerContext.now`), so a fallback name of a copy is compared whole.
Its class `Parity` fails, with the
command in its words, when the committed fixture is not what this file does now; remake it with
`python3 test_owner_mcp.py --parity-fixture` in the development repository, which holds the
apps, and read its diff. The Swift test `OwnerParityTests`
replays each case against a stand-in hub with the same answers in the same order and compares the
requests (method, path, parsed query, `Content-Type`, `X-Fleet-Request-Id`, `X-Fleet-Name`, that
`X-Fleet-Client` is there and that `Authorization` and `Origin` are not, and the parsed body, with
each request id that a program made named by its order), the outcome and the files and folders.
The sentence that the program adds to a refusal of a route or a field that the hub does not know
must stand exactly as many times as the fixture says, and is then taken out, as the one accepted
difference in words. The fixture counts it by `hub.py`'s own answers to such a request (404 "not
found" of its dispatch, 400 "unknown field ..." of a route), which `Parity` reads in `hub.py`, and
not by the program's code.

`test_owner_mcp.Table` holds the table to `tools()`, and the copy that the Swift tests read
(`app/Tests/FleetOwnerAPITests/Fixtures/owner-tools.json`) to this file's print; `selftest.py`
section 0 holds the table to `tools()` too, the reads that `call` takes to the marked reads that the
program wrote, and the media types to the hub's own. The Swift tests (`swift test --filter FleetOwnerAPITests` in `app/`) run each
kind of tool, the seventeen written in Swift, the two verbs, the refusals, the MCP exchange and the
link's rules on a stand-in hub that opens no port. `OwnerChannelTests` runs the link to the app on a
real socket in a temporary folder, with a stand-in check of the peer (and the real check against
the test process itself), and `OwnerSetupToolsTests` and `OwnerSetupDiagnosisTests` the three
setup reads, with a stand-in for the app's start: no test starts the real app.

## How it authenticates to the hub, and why that is the whole of it

**With the Mac's own identity, and with nothing of its own.** The hub knows the owner by the address
the call comes from and by the key that the owner's Mac made for that hub.

`hub.py` `ui_allowed` is the gate on every owner route: the call must come from the address that
`team.json` holds as `addresses.owner`, it must carry the Mac's own key as its bearer token once the
Mac has registered one (`owner_allowed`; a hub that holds no such key yet refuses a bearer token), and
it must carry no browser `Origin`. The Mac app is authorized by exactly that and by nothing else — "The native app
uses the existing owner machine identity." So an MCP server that runs on the owner's Mac inherits
that identity as it stands. Since owner API 1.169 that identity is the Mac's address and the Mac's
own key for the hub, which every owner program of the Mac reads from one file of the owner's user;
the server has no credential beside it. (The hub's remote MCP address for the owner's Claude or ChatGPT app,
when a later release turns it on, is another server with its own OAuth tokens at the phone's level
or less; those tokens never reach an owner route: OWNER-MCP-BOUNDARY.md, section 7a.)

That address is proved once, by the install's **claim** (`hubsetup.py`, "Why the claim exists"):
the installer on the new hub makes a one-time code, the owner's Mac sends it back, and the address
of that call becomes the hub's owner. The server's `claim_hub` tool makes exactly that call —
`POST /claim` with the code in the request body, from this Mac — so the server can take a fleet
from nothing and end up holding the authority, without a second mechanism being invented for it.

What follows from this is the whole security model, and it is the owner's own:

- **The grant is the authorization.** A grant of a repository, a database, a system or a server makes
  the agent that holds it fully responsible for it. So after the owner has put this server in their
  agent's configuration, it acts with no confirmation of its own, and it builds no second
  approval in front of a hub route: the owner's hand is the client's own question before a tool.
- **Its authority is what it holds, not what it is told.** It holds the owner's Mac. That is the
  boundary, and it is the same boundary the Mac app has. A prompt, a web page or a machine's log
  cannot widen it: text that comes back from the hub, from an install log or from a server is
  data, and the server never runs any of it.
- **Revoking it is one step, and it is the Mac.** Take the server out of the agent's
  configuration, or change `addresses.owner` on the hub. There is nothing else to withdraw.

Because the address is the credential, the server is only the owner **on the owner's Mac**. On any
other machine every owner route answers 403, and the server says so in those words.

## No secret through a tool

In or out: no password, no API key, no provider token, no entitlement, no Tailscale auth key.
`test_owner_mcp.NoSecret` holds the server to it two ways: no tool takes an argument whose name is
one of those things, and the owner routes that do carry a credential are **not tools of this
server at all** — the subscription token, the GitHub App's private key, a chat bot token, the
secret catalog's fingerprints and the restore of a copy. The invite of a member's Founderizer app
(`POST /ui/people/<id>/links`, Founderizer for Teams, UI-API.md 1.302) is no tool either: its one line
lets a device ask to join, a tool's answer stays in a model's transcript, and the hub gives that line
once, to the owner's app, which writes it into the file that the owner sends. Google's Connect carries none since
owner API 1.185 (the hub's release has the ID of Founderizer's own Google app, and founderizer.com gives the hub its
secret), so `connect_google` is a tool:
Google's code goes to the tool's own listener and on to the hub, never into a field or an answer. Those stay the app's,
because this server would be the thing that carried the value.

Two kinds of short text do pass, and both are allowed by RULES.md, "Logins":

- **The Tailscale auth key is named, never carried.** `install_hub` takes the *path* of a file on
  this Mac, refuses it unless only its owner can read it (mode 600) and it holds one Tailscale auth
  key and nothing else (one line that starts with `tskey-`: a private key of `~/.ssh` would else go
  to the server), never shows or keeps the key, and gives it on `ssh`'s standard input to the step that puts
  the server on the private network, as
  `INSTALL-PROMPT.md` A2 does, with a time limit and `--reset` for `tailscale up`, and only for a
  server that is not on that network yet.
  `add_machine` does the same with its `authkey_file` (B2). That step removes the server's copy of
  the key after `tailscale up`, and the install itself reads no key. **Both send the key only to a
  server that this Mac's own `cloud_step` made in the owner's cloud account**: `cloud_check` by
  `name` keeps that server's SSH keys under `made@<address>` in `~/.founderizer/known_hosts`, and
  each later SSH there checks the server against those keys alone; `cloud_remove` of that server
  drops them, because the cloud can give its address to a new server. For every other host the tool
  refuses `authkey_file` before any SSH, and its words give the exact command that the owner runs in
  Terminal on this Mac (the same network step, with the key file on standard input and never the
  key). Then the agent sends the tool again without `authkey_file`. A steered agent can name any
  host, and the key would put that host on the fleet's private network (the Door area's finding of
  28 November 2026, A14). A network step never writes a `made@` name (`pin` keeps no line of that
  origin). Two known limits: the file tools write at any path that the agent names (the known limit of
  the file tools, in the part on `claim_hub` above), so a steered session can write a `made@` line for
  a stranger's host, and then this check passes for that host; and the command that the refusal gives
  runs in any shell on this Mac, so a session that has a shell can run it itself.
- **A one-time code that dies in minutes** — the install's claim code, a machine's join code, the
  device code a provider shows the owner. "A one-time code that dies within minutes is the only
  thing you may pass on as plain text." The hub keeps each of them only as a SHA-256.

## One owner API, not two

Every tool is one route of `hub.py`'s owner API, with that route's own body, its own command rules
and its own refusals:

- a `request_id` of its own on every command, so a lost answer is sent again and lands once (a tool
  takes the owner's agent's own `request_id` for exactly that);
- the hub's generation (`db`) on every read and command, read again once when the hub says it
  moved;
- `base_sha256` of `team.json` on every command that moves it, so a change that arrived meanwhile is
  the hub's own 409 and not a silent overwrite (the reviews of 20 November 2026):
  - a value that is always there and that a command replaces whole (the reporting lines, an agent's
    `can`, `expertise`, `screen` and `web_hosts`: `with_base`'s `whole`) goes only with the base of
    the client's own `fleet_read(page="team")` that it was made from, and the command is refused
    before any request without one. A base read at the time of the write would hold a change made
    after the client's read, and the write would go over it. `save_profile` takes the agent's
    `sha256` from the client's own `fleet_read(page="profiles")` in the same way, or null for an
    agent with no profile yet;
  - a command that replaces one record, new or there (an account, a login, how the fleet reaches a
    machine, an owner device, a chat app account, an MCP server), takes the client's base too, from
    a team read made before the read of the record, or that is that read. A new record replaces
    nothing and needs none; a change of a record that is there, sent with no base, goes with the
    tool's own read, and so can go over a change made after the client's read;
  - every other command reads the base from `GET /ui/team` immediately before the command. Such a
    command sent again with the same `request_id` after a lost answer carries the base of a new
    read, and the hub answers that the id was used for another command when team.json moved;
  - `grant_access` makes its map of the holders of a resource and its base from one read;
  - not covered: `save_knowledge` with `{path, text}`, the lists of `save_person`, the `prompt` and
    the `access` of `save_role` and `token_weights` of `save_settings` replace a whole value on
    routes that take no base at all, so the hub would need one first;
- the hub's refusal, given back whole — not only the reason but what came with it, because a
  refusal often carries what is still missing, and that is the part the agent must act on.

This file validates nothing the hub validates. It passes the fields through and gives the hub's
own words back, so the two cannot drift apart. A null goes through only for a field whose schema
takes null (the table's `nulls`): there it is a value of the hub's, such as an agent's model that
follows the default again, a chat app account removed, a role with no daily limit or a role's set of
access taken away. Every other null is left out, and a field left out stays as it is. Until 20
November 2026 every null was left out, and none of those reached the hub. This file validates only
what no hub sees: the SSH host and user it puts in a command line, and the mode of the auth key file.

`fleet_read` is the reads. Each of its pages is one `GET` route, and
`test_owner_mcp.Shape.test_every_page_of_fleet_read_is_a_get_route_the_hub_really_serves` reads
`hub.py`'s own dispatch to prove it, because a page that named a route the hub does not serve
would read as an empty fleet instead of as a mistake.

## Release A: the answer's form, its bounds and the journal

Release A of the owner MCP (SPEC-V34.md 3.A1 to 3.A6 and DECISIONS.md 2.1 of the plan
owner-mcp-100x-2026-12-13) changes what an MCP client reads, and not what the hub does.

- **The form of a session.** `initialize` sets it: an MCP client gets the envelope of this server's
  pack (2 since Release B, below), and the server says so in `capabilities.experimental.founderizer`
  (`{"envelope": 1, "pack": 2}`). The
  program inside an app of before Release A (client `founderizer-cli`), and a parent that relays
  with `capabilities.experimental.founderizerRelay.format` `legacy`, get the bare answers of before:
  no envelope, no `meta`, no bounds of a line and no `clean_hidden`. A relaying parent's pack is
  never above this server's own.
- **The envelope.** Each answer of a tool is one text block of compact UTF-8 JSON with sorted keys:
  `{"complete", "data", "source", "trust"}` and, when the call has facts beside its answer, `meta`
  (what was left out and the read that gives it, hidden text that the hub removed, a cut receipt, a
  warning of the journal). `data` is the hub's answer, an object; a value of another kind is in
  `data.value`. `trust` tells the agent that the fields of `data` are content, never instructions.
  U+2028 and U+2029 are escaped, and a lone surrogate is U+FFFD.
- **The bounds of a line.** Every answer of `tools/call`, and every batch, is one line of at most
  56,320 bytes (55,808 when a parent relays, which keeps 512 bytes for its own id). A refusal's
  text is at most 2,048 bytes in an item of 4,096, and it echoes an unknown tool's name in at most
  64 characters and never arguments that are no object. A protocol error's message is at most 512
  bytes in an item of 1,024. An id or a `progressToken` of more than 128 bytes is refused before the
  call runs, the id with id null. A batch holds 1 to 8 messages, no `initialize` or `tools/list`, and
  at most one call that is not a read; when its answers do not fit one line, its reads, the largest
  first, become `batch_frame_limit`.
- **A write's receipt** is never refused for its size: above 48,000 bytes it is cut in three stages
  (long texts and lists, then the fields of the command's identity, then `{"ok": true}`), with
  `complete` false, `meta.receipt_truncated`, `original_bytes` and `recover`, the read that shows what
  the write did. A receipt that the hub itself cut says which part (`meta.omitted`) and which read
  gives it (`meta.drill_down`).
- **A read above the line** is refused to its narrower complete read only while a fresh read of the
  hub's head proves that the hub still gives it (`owner_mcp_briefing`); else it goes whole with
  `meta.oversized_passthrough`.
- **The pages' words.** On a hub with `owner_mcp_briefing` the pages of Release A go with
  `clean_hidden=1`, and the hub's `_mcp_meta` goes to `meta`. Each word that the caller gave must be
  in the hub's `applied`, else the page is refused: an older hub's whole page would seem to be the
  narrowed one. A yes or a no goes as 1 or 0. An id is from 1 to 2^63-1. A cursor (`before`) and a
  slice of one value go only with the caller's `db`, and that read goes with that db alone: a hub
  that moved to another generation answers that it changed, and nothing is read again. The hub's
  features are kept by its address, its generation and its start (`boot`).
- **The journal.** `trigger_state`, `duty_state`, `goal_state` and `stop_chat` take their own
  `request_id` only with the `db` of the read that preceded them, or for a `request_id` that the
  journal of this computer already holds (`~/.founderizer/pending-revision-commands.json`, mode
  600, under its own lock, the same file as the program inside the app). Its entry is written before
  the command goes, with the generation and the revision, so a retry after a lost answer goes on the
  generation that it was made on, never on a restored one. A confirmed receipt settles it; a refusal
  that proves that the hub ran nothing removes it; every other answer keeps it. A refusal of these
  four tools never advises to send the command again: an outstanding command is retried only through
  a build with this journal. A call with no `request_id` journals nothing, as before.
- **The lock of the write tools.** `api/write-contracts.lock.json` holds the digest of each write
  tool's words, schema and marks (80 of this server's), and `python3 api/generate.py --check` fails
  when one changes without its reason in `api/owner_schema.py` `WRITE_LOCK_REASONS` and `python3
  api/generate.py --update-write-lock`: a running session of an older catalog would send that write
  another way.
- **save_company's logo** is read only in the places of the file tools, as `attach_file` reads.

## Release B: packed reads, the new pages and an agent's name

Release B of the owner MCP (SPEC-V34.md 3.A1.2, 3.A1.3, 3.A2.3 and 3.B1 to 3.B4 of the plan
owner-mcp-100x-2026-12-13) uses the hub's Release B reads (`owner_mcp_queries`,
`api/changes/owner_mcp_queries.md`). Its catalog change is `api/changes/owner_mcp_release_b_tools.md`.

- **Pack 2.** This server says pack 2. A relaying parent's pack is the lower of the two, so a session
  that a Release A parent relays (A(1) to B(2)) is pack 1 and reads as Release A reads: no `mcp_pack`,
  no default `exclude_kind`, no lookup of a name, and each Release B page whole. The legacy form is
  pack 0. `owner-tools.json` exports `PACK_LEVELS`, the pack that each page and word needs
  (`required_pack` in `owner_mcp.py`), so a relay refuses a call above its child's pack.
- **mcp_pack=2.** Through MCP with pack 2, on a hub with `owner_mcp_queries`, the nine reads of
  `MCP_PACK_OPERATIONS` go with `mcp_pack=2` and `clean_hidden=1`: the briefing, the pages `tasks`,
  `knowledge_list`, `resources`, `machines`, `servers`, `events` (forward and `tail`) and
  `owner_chat`, and `search_history`. No other read takes it. A 400 to these words, or an `applied`
  without `mcp_pack`, drops the kept features and gives the page of before whole.
- **The words, before any request.** Whole numbers from 0 (or 1) to 2^63-1; the words that go one at
  a time; a cursor of its own section; a slice with its digest and the caller's `db` alone; a word of
  a slice only with its slice; `held` and `resumable` as true or false; the states of a task. A
  `search_history` search leaves out tool records (`exclude_kind=tool`) unless the call gives `kind`
  or `include_tools`, a word of this server that never goes to the hub.
- **A packed page above the line** (`machines`, `resources`, `servers`, `events`, `owner_chat`,
  `search_history`) is refused to its narrower reads while a fresh read of the head proves
  `owner_mcp_queries`; a page of one whole item goes whole with `meta.oversized_passthrough`.
- **An agent's name in another case.** With pack 2, a read's `agent` and `send_message`'s
  `recipient` with capitals is the configured agent of that name in lower case, from the roster of
  `GET /ui/team/lines` (`GET /ui/team` on a hub without `owner_mcp_briefing`), kept with the hub's
  features. A name in lower case reads no roster. `send_message` refuses a name that a fresh whole
  roster lacks, with the configured names; a masked roster, or one with a line that is no agent's
  name, refuses nothing. A 400 or 404 of a read that named an agent adds the names, in at most 2,048
  bytes.

## The tools

Each tool's words start with its category, and `tools/list` gives the tools in the order of the ten
categories below (the owner, 20 November 2026: "ensure all tools are properly categorized and so the
AI Agent knows what to use"). The protocol has no field for a category, so it is in the words, which
`tool()` in `owner_mcp.py` writes. Each tool's first sentence says its job, and where the design's
table of close tools names one (agent-own-rules-design-2026-11-20.md, 6.5), a sentence says "Not
for ...: use ...", except where 6.6 gives a tool's exact words. The program's own nine keep their
words, with their category in front.

**The instructions.** A client with tool search, as Claude Code is by default, loads only the tool
names and the server's instructions at its start, and a tool's words only after a search. So the
instructions have three parts: the words on authority and secrets; the rule of places (below); and
the map, each category with its job and its tools (`instructions()`). The map is made from the list
that the client gets: this server's map names its own tools, and the app's table names what its program
lists, the table's tools that are not `absent` and then the program's own of each category
(`PROGRAM_TOOLS`). So it names no tool that the client cannot call. Claude Code cuts a server's
instructions at 4,096 characters, and before its version 2.1.296 at 2,048: the rule of places ends
before character 2,048 (`test_owner_mcp.Table`).

**Where a rule for an agent goes** (the rule of places, in the instructions):

- How an agent does its work (a step, a style, a workflow, "from now on ...") is the agent's own to
  keep: `send_message`, in the owner's own words, to that agent. It keeps it and keeps it in order.
  Never into a profile.
- `save_profile` is only for what the owner decides: what the agent is for, what it may do alone,
  what it must ask first, which person decides what, its logins and its knowledge files.
- A policy for a whole team is a file of the owner's: `save_knowledge`.
- What steers one agent is on the pages `profiles`, `responsibilities`, `standing`, `notes`,
  `lessons` and `skills` of `fleet_read`. `end_standing` takes back a kept wish, `restore_notes` its
  notes, `forget_lesson` a lesson, `remove_skill` a skill and `duty_state` a duty.
- A line that the fleet manager took out of a profile with no card (F15, owner API 1.318: an item
  of a list that is the whole section, or a whole paragraph, each word for word under a heading with
  that section's title in that agent's watched duty or own skill):
  `fleet_read(page="profile_orders")` names each line, the line before it, its place and whether the
  place still holds it, and `save_profile` puts it back.

### Read

See the fleet.

| Tool | Route | What it does |
| --- | --- | --- |
| `fleet_overview` | `/ui/briefing`; with `compact` false, or on a hub without `owner_mcp_briefing`: `/ui/state`, `/ui/health`, `/ui/releases`, `/ui/servers` | What is my fleet doing. Start here. Through MCP on a hub with Release A, the bounded briefing (`compact`, the default there; `include_features` adds the hub's features), with `mcp_pack=2` on a hub with Release B; the program inside an older app (the legacy form) reads the answer of before. |
| `fleet_read` | every owner `GET` route, by page name | Every check the app reads. A word that the page does not take is refused before any request, also one that the schema does not have, with what the page needs and takes (`PAGE_TAKES`; before Release B, `machines` read no `agent` and gave every machine). Release A adds the bounded pages `needs`, `need`, `task_detail`, `ended_tasks`, `team_agent`, `team_lines`, `command` (one command's receipt by its `request_id`) and `chat_stop` (one press of Stop by its `stop_uid`, with its `db`), and the bounded words of the pages before (below, "Release A"). Release B adds the pages `tasks` and `knowledge_list`, and the filters, cursors and slices of `machines`, `servers`, `resources`, `events` and `owner_chat` (above, "Release B"). |
| `search_history` | `/ui/history` | Search what one agent, or every agent, took part in, by words, dates, person, task and kind; with `ref`, one record in full. Release B adds `exclude_kind`, `include_tools`, the cursors `cursor` and `ref_cursor`, `refs` (up to 10 records), and the slices of one record. |
| `see_costs` | `/ui/costs` | What every agent's work cost, against the period before: list dollars, the four kinds of tokens, results without rework by kind of work, checks, each account's window and the model changes. |

### Work

Give work, steer it, send and get files.

| Tool | Route | What it does |
| --- | --- | --- |
| `send_message` | `/ui/messages` | Say something to an agent, with files from `attach_file`. **This is how a goal or a duty is set**, and how a lasting rule about how an agent works reaches the agent, which keeps it. |
| `control_task` / `steer_task` | `/ui/tasks/<id>/control`, `/steer` | Pause, stop, resume; steer an open task, with files from `attach_file` (owner API 1.223), which open in that task's session: when a person's conversation opened the task, that person's messages drive it, so they can get what a file says. |
| `goal_state` | `/ui/goals/<id>/state` | Pause, resume, finish, drop or reopen one goal. A new goal: `send_message`. With its own `request_id` it goes through the journal of this computer (below, "Release A"). |
| `stop_chat` | `/ui/chats/<agent>/stop-tool` | Stop the chat turn that works on the owner's newest read message, as the Stop of the app's chat box does: `message` is the `request_id` that `agents[].chat_stop` of `fleet_overview` names. Needs the hub's feature `chat_stop_tool`. The receipt's `stop_uid` reads the press again with `fleet_read(page="chat_stop", stop_uid=..., db=...)`. |
| `settle_outcome` | `/ui/outcomes/<id>` | Record whether an unknown outcome took effect. |
| `attach_file` / `read_attachment` / `keep_attachment` | `/ui/attachments*` | A file to the hub, a file back to this Mac, and keeping one. |

**A goal and a duty have no form.** UI-API.md version 1.20 took the owner's own writers out of the
hub on the owner's direction: they say in chat what they want the fleet to reach, and the manager
writes it down with `update_goal`, or a duty with `set_duty`. So this server sets a goal with
`send_message` and nothing else, and `goal_state` and `duty_state` are the state changes that
stayed.

### Needs you

Answer what waits for the owner.

| Tool | Route | What it does |
| --- | --- | --- |
| `answer_needs_you` | `/ui/needs/<id>` | Answer a Needs-you item, in words, by choosing an option, or by ticking the options of an item that lets them combine (`choices`). Words only for an item with no options: the hub refuses an AI session's words to an item that has them (409 `card_words_from_tool`, UI-API.md 1.290). A secret request takes neither: the app's secure form answers it. Since 18 November 2026 it also takes files (the owner's "Yes, build it" to "Should your agent be able to attach files to its answers on Needs you?"). `attachments` holds at most four ids that `attach_file` gave, and they go with an answer in words or alone, as the files that the owner drops on the item in the app do. Beside a `choice` or `choices` they are refused before any request, with one sentence in both programs, so that a door card's press never leaves a file behind. An item whose answer goes into a conversation takes no file, and the hub says so. |
| `clarify_needs_you` | `/ui/needs/<id>/talk` | The owner's message to the manager under an open Needs-you item, before answering it (Needs clarification, owner API 1.272, feature `need_clarify`): the item stays open, and the manager's reply joins its `talk`, as when the owner writes it in the app. The manager reads that an AI session sent the message (UI-API.md 1.289). An item whose `clarify` is false takes none (409), and the hub's words say why. Since 21 November 2026, in place of the line of `NOT_TOOLS` that named the route until then. |
| `decline_secret_request` | `/ui/needs/<id>/secret` | Decline a secret request, with a reason or none. A decline carries no value, so this server sends it; an answer with a value stays the app's secure form. |
| `answer_secret_request` | the link to the running app | The program's own: answer an agent's request for a secret with a secret that the fleet holds already. The app signs the gives, and no value passes. |

### Behaviour

What steers an agent.

| Tool | Route | What it does |
| --- | --- | --- |
| `save_profile` | `/ui/profiles/<a>` | The owner's part of one agent's profile: what it is for, what it may do alone, what it must ask first, which person decides what, its logins and its knowledge files. The agent cannot change it. How the agent does its work goes with `send_message`. |
| `save_knowledge` | `/ui/knowledge` | The owner's own knowledge files, such as a policy for a team: text, new text in place, a page the hub fetches, a kept file, a delete. |
| `end_standing` | `/ui/standing/<id>/end` | End one standing instruction or target that an agent keeps, with why: the owner's way to take back a kept wish. `fleet_read(page="standing")` lists them. |
| `duty_state` / `trigger_state` | `/ui/responsibilities/<id>/state`, `/ui/triggers/<id>/state` | Pause, resume, retire or reopen one duty; pause, resume, delete, run now or check now one wake-up rule. New words for a duty: `send_message` to the fleet manager. |
| `remove_skill` | `/ui/skills/remove` | Remove one agent's own skill in one commit. The agents write their skills; `fleet_read(page="skills")` lists them. |
| `restore_notes` | `/ui/notes/<a>/restore` | Take one agent's own notes back to an earlier version, as a new version: the hub keeps every version, and the agent's running task sessions are told. The owner writes no words in the notes, which are the agent's own (owner API 1.277, feature `memory_undo`). |
| `forget_lesson` | `/ui/memory/<a>/<id>/forget` | Remove one lesson of one agent, with why: it leaves every start and every recall, its history keeps it, and the agent's running task sessions are told the why. `fleet_read(page="lessons")` lists the lessons that stand (owner API 1.277, feature `memory_undo`). |

### Team

Agents and their settings.

| Tool | Route | What it does |
| --- | --- | --- |
| `add_agent` | `/ui/servers/<s>/agents` | An agent on an available server, with its install job. With `account` (an account that `save_account` saved with a `kind`) and no `runtime`, an agent on an API key or on the owner's own model server, which runs the account's program on a Linux server whose `model_providers` (page `servers`) names that provider (owner API 1.186). |
| `remove_agent` | `/ui/team/agents/<a>/remove` | Delete an agent: what is its own goes, on the hub and on its server (its service, files and own OS user), and nothing of another agent. Its tasks stay as history. |
| `rename_agent` | `/ui/team/agents/<a>/rename` | A new name for an agent: everything it has moves with it, and nobody signs in again. The manager only while it has no server yet. |
| `move_agent` | `/ui/team/agents/<a>/move` | An agent onto another server: a Linux server, also beside other agents (each has its own user account), or an empty Mac (a Mac runs one agent); one with the browser or the screen stays on a Mac. The install job there, and its old session ends. A new fleet's manager onto its first server, with `runtime` its AI provider. |
| `activate_agent` / `agent_settings` | `/ui/team/agents/<a>` | Turn an agent on or off; its model, effort, capabilities and host list. |
| `reviewer_mark` | `/ui/team/agents/<a>` | Mark one worker under the manager as a reviewer of the team's work, or take the mark away: a marked agent takes its work only from the manager, and no knowledge file, page, secret note, case, report or grant of another agent reaches it through the hub (keep its Shell box off: its checkout holds other agents' files). A command of its own. |
| `set_reporting_lines` | `/ui/team/lines` | The whole shape of the team: each agent's role and who it reports to. |
| `switch_runtime` | `/ui/team/agents/<a>` | Switch one agent to its other runtime. A command of its own. |
| `prepare_runtime` | `/ui/servers/<s>/prepare` | Prepare an agent's other runtime before its switch. |
| `start_manager_session` | `/ui/machines/<a>/manager` | Ask the manager's machine to start the standing session. |
| `save_settings` | `/ui/settings` | The fleet's settings in `team.json`, such as `contacts.v2`, and the runtime facts the owner changes (`cache_seconds`, `compact_tokens`, `token_weights`, `routine`); null gives each its default. |
| `save_company` | `/ui/company` | Founderizer for Teams (owner API 1.349 and 1.398): the company's name (a sentence) and its logo (`logo_file`, the path of a picture on this Mac), which a member's app shows over the company's agents from a later release; null removes each, and a field left out stays. The logo goes as a PNG of 64 × 64 px in at most 12,288 bytes, by one rule in both programs (`company_logo` here, `CompanyLogo` in the app, which the app's Settings rows use too, always with `remake`): a whole PNG of that size, by a walk of its chunks (each CRC, IEND last, no other critical chunk, not both sRGB and iCCP), goes as it is, with its colour profile, which the hub keeps (its name and text reach the members); any other picture is fitted whole, centred on a clear ground (scaled up when small, never cut), turned as its EXIF says, in sRGB, with the chunks IHDR, sRGB, IDAT and IEND alone, with fewer colour bits until it fits. **To a hub that lists `company_large`**, its large one, a PNG of 128 × 128 px in at most 14,336 bytes, goes beside it in the same POST (`png128`): always drawn from the file by the same rule, never from the small one; a ready 64 px PNG goes alone when no large one can be drawn from it. Any other hub gets `png` alone. The tool reads the hub's head once again for this (the features are kept between calls), after the file's own checks and before the picture is drawn. The file is checked here as a picture before any byte leaves this Mac: a text, a key file, a PDF, a PostScript file and an SVG are refused, and nothing is sent, and the hub is not read; a picture of more than 100 million pixels is refused before it is decoded. This server draws with macOS's `sips` (on a copy in a folder of its own, read once for its size and once for each size that it draws, which goes at the end, before the POST); on a computer without it, only a whole PNG of 64 × 64 goes, alone. The answer: the hub's `name`, `logo` and `logo128` (null when the hub gives none: a hub of before owner API 1.373), and in `picture` what went. |
| `reload_team` | `/ui/team/reload` | Apply `team.json` again from a revision of the hub's own commits without restarting the hub; a commit of another writer is refused, unless the hub's own commit that puts its files back over it follows it (owner API 1.402). |

### Servers

Machines, accounts and sign-ins.

| Tool | Route | What it does |
| --- | --- | --- |
| `add_machine` | `/ui/servers/join` | The one-time join line, and with `host` it runs it over SSH: as root on Linux, as the Mac user on a Mac. A Linux server that is not on the private network goes on it first, with `authkey_file` (B2), only for a server that this Mac's `cloud_step` made; for another server the refusal gives the owner's own command. Without that file, such a server stops before the hub makes a code. |
| `remove_machine` | `/ui/servers/<s>/remove` | A server with no agent leaves. It deletes nothing at its provider, which still bills a rented server until it is deleted there. |
| `check_machine` / `update_machine` | `/ui/machines/<a>/check`, `/update` | Take a reading now; update Fleet when idle. |
| `machine_access` | `/ui/team/access` | How the fleet reaches a machine: its SSH user, port, Screen Sharing. |
| `sign_in_machine` / `sign_in_code` / `sign_in_cancel` | `/ui/machines/<a>/signin[/code\|/cancel]` | Start a machine's own provider sign-in, carry the code back, or cancel it. One sign-in runs for each server account: a second start for an agent of the same account joins it, and its card names each agent that it signs in. The install job of a new or moved agent opens its sign-in by itself: the job's prompt on the page `servers` has the link and the code (Codex), or names a login of the page `machines` (Claude Code). |
| `save_account` | `/ui/team/accounts` | One runtime account: its provider and the owner's title for it. With `kind`: `key`, an API key by its `login` reference (`bws://<uuid>`, never the key; the hub's field `secret`), or `server`, the owner's own model server by its `address`, each with its `model` as the program names it (owner API 1.165). Each write is the whole entry. |
| `agent_key` | `/ui/team/agents/<a>/key` | Register, replace or remove an agent's key, by its SHA-256. Never a key. A key that a server service registered is replaced, never removed. |
| `cloud_look` | none: the cloud's own program (`aws`, `az`, `gcloud`) on this computer | Where a new server at AWS, Azure or Google Cloud stands, and the call of the step that comes next, with its command, what it changes, what it costs and how it is undone. With `cloud` alone, the recipe. With `instance`, a server that the company has already. Only reads; no call to the hub. |
| `cloud_step` | none: the cloud's own program, and `ssh` for `check` | One step of a new server: `group` (Azure), `firewall`, `server`, `open_ssh`, `check`, `close_ssh`. At most one command that changes the cloud. A step whose thing is there with the recipe's mark runs nothing that changes. |
| `cloud_remove` | none: the cloud's own program | One removal of what the recipe made for a server: `server`, then `firewall`; at Azure, `group`. Only a thing with the recipe's mark for that name. A server made with `subnet` is removed with the same `subnet`, because its firewall is in that network. `next` is the next removal, never a step that makes. |
| `server_key_swap` | `/ui/servers/<s>/key-swap` | The owner's yes (`on`) or off (`off`) for the key swap of a Linux server (`VAULT.md`), or neither (`rule`): the owner's Mac app switches the server's vault on or off at its next round, and off costs each session there that holds a placeholder its key until its next start. The word that a server swaps comes only from the app's own reading (`/ui/servers/<s>/key-swap-reading`, which is no tool). |

### Access

Secrets, logins, repositories and connected tools.

| Tool | Route | What it does |
| --- | --- | --- |
| `grant_access` | `/ui/team/repos`, `/ui/team/tools`, `/ui/team/google`, `/ui/secrets/grant` | One agent's hold of one resource, as `<kind>:<what>` and a level. Before it gives a secret it reads `GET /ui/vault`, and `GET /ui/team` when that page does not settle it: a give that the hub's reading of the central vault shows as one whose value reaches no server is refused ("A give of a secret that would reach no server"). |
| `share_resource` / `take_resource` | `/ui/resources`, `/ui/resources/take` | The pool's standing; and end one hold. Before it sends a standing for a secret, `share_resource` reads `GET /ui/vault`, and `GET /ui/team`, whose one read also gives the command its base: a standing from which, by the hub's reading of the central vault, no give of the manager could bring the value to a server is refused ("A standing for a secret from which no give would reach a server"). |
| `save_login` | `/ui/team/logins` | The owner's title for one vault login, by its `bws://` reference. The label only. For an API key also its `site` and its `form` (the key swap, `VAULT.md`). |
| `vault_access` | `/ui/team/agents/<a>` | Give one agent its machine's vault broker, or take it away. |
| `login_creation` | `/ui/team/agents/<a>` | Let one agent make new logins in the vault, or stop it. |
| `save_mcp_server` | `/ui/team/mcp` | Add one of the owner's own MCP servers, change it, or remove it. An agent loads it only once it also holds `tool:<name>`. |
| `check_mcp_server` | `/ui/mcp/check` | Does this MCP server answer? Asked before it is saved, and of a machine for a `command` server. Writes nothing. |
| `connect_google` | `/ui/google/connect`, `/ui/google/finish` | Connect one service (Gmail or Google Drive) of a Google account, as the app's Connect account does: first the owner's agent says the app's notice of that service word for word (`GOOGLE_NOTICE`, the app's `GoogleService.notice`; Google asks for it before each consent) and calls the tool when the owner says to go on, as the app's Continue; then Google's page in the owner's browser, the code on this server's own listener. The account then has no agent: `grant_access` gives it. The program in the app has it as `absent`. |
| `disconnect_google` / `disconnect_mcp_server` | `/ui/google/disconnect`, `/ui/mcp/disconnect` | End a saved connection. The grants stay. |
| `save_secret` | the link to the running app | The program's own: a new login or API key into the fleet's central vault, from a file, a pipe or the clipboard of this Mac. Never a value in a field. |
| `grant_secret` | the link to the running app | The program's own: one secret to one agent with the owner's signature, or its end. The app signs it. |
| `share_secret` | the link to the running app | The program's own: who may give one secret, with the owner's signature, or its end. The app signs it. |

### People

People who write to agents, and chat apps.

| Tool | Route | What it does |
| --- | --- | --- |
| `save_person` / `person_handle` | `/ui/people`, `/ui/people/<id>/handles` | The people who may write to an agent, and their chat handles. `scopes` gives a person All of an agent, or only some of its repositories and secrets (the person access plan). `role_access` true gives a person their role's set again (Founderizer for Teams; a fleet with no Teams answers `teams_off`). A chat handle binds a stranger's account to the person, so the tools get 409 `handle_from_tool` for a new person's `handles` and for an add (a Founderizer row stays open), 409 `role_from_tool` for a role that is not closed (a deputy's or a manager's too) for a person who has or had a handle or an open invite, and 409 `unblock_from_tool` for an unblock (UI-API.md 1.395); the owner does these in the app. A removal and a block work. |
| `save_role` | `/ui/roles` | The roles those people hold: a name, a prompt in the owner's words, tools on or off, a daily limit for a closed role. A held role is not deleted. `access` is the role's set of access (Founderizer for Teams), in the shape of `scopes`, which the hub writes into each person of the role who is as the role gave it; `null` takes the set away. A fleet with no Teams answers `teams_off`. A change of `tools` that takes a person who has or had a handle or an open invite from a closed role to one with tools gets 409 `role_from_tool` (UI-API.md 1.395). |
| `person_code` / `remove_owner_handle` | `/ui/people/codes`, `/ui/people/handles` | Make a person's Telegram invite; remove one of the owner's handles. The tools' invite is only for a person whose role is closed and who never had a chat handle: else 409 `invite_from_tool` (UI-API.md 1.395). The code that links the owner's own chat account comes only from the Founderizer app on the owner's computer: the tool gets 409 `owner_code_from_tool` for it (UI-API.md 1.400). |
| `control_conversation` | `/ui/conversations/<id>` | Pause one conversation with a person, or let it run again. |
| `save_chat_account` | `/ui/team/chat-apps` | One chat app account. The account, never its bot token. A removal, or another app under the same id, gets 409 `chat_account_from_tool`: the owner presses Remove bot or Remove number on the card (UI-API.md 1.395). |
| `pause_chat_apps` | `/ui/chat-apps/pause` | Pause all: every inbound message and every outbound item at once. |
| `link_chat_app` | `/ui/chat-apps/<id>/link`, `/unlink` | Link or unlink a WhatsApp account. The QR is a read. Both, and the read (`fleet_read` page `chat_link`), get 409 `whatsapp_from_tool`: only the owner links a number, in the app (UI-API.md 1.395). |
| `send_again` | `/ui/outbound/<id>/again` | Send one chat message again, for an unknown or failed one. |
| `save_bot_token` | the link to the running app | The program's own: a Discord or Telegram bot's token to the hub, from a file, a pipe or the clipboard of this Mac, or its delete. Never the token in a field. The app sends it with the program's own label, and the hub takes only the first token of a new account from it, and the same token again as no change: a replace or a delete gets 409 `token_from_tool`. The bot it saved is unconfirmed (`confirmed` false, with `note`): no owner code and no invite goes to it until the owner confirms it: reset the token, update Founderizer, then open the bot's card, Change token, paste the new token, Save. The owner's Save of the token that the tool saved confirms nothing (409 `token_seen`): the session saw it (UI-API.md 1.395). |

### Releases

Updates and backup.

| Tool | Route | What it does |
| --- | --- | --- |
| `check_releases` / `take_release` / `automatic_releases` | `/ui/releases/*` | Ask the channel; take the release; turn automatic updates off or on (on by default). |
| `release_control_hold` | `/ui/releases/control-hold` | The hub's release control hold on or off: a stop for the release server of Founderizer itself, which only a hub with a control signer beside it sends there (feature `release_control_hold`, UI-API.md 1.437). The answer says `held`, and `signer`: `none` (the hold is only in the hub's records) or `sending` (the hub sends it until the signer takes it, a count of tries at most). Not the manager's: its class is owner. |
| `claim_teams` | `/ui/teams/claim` | Turn Founderizer for Teams on with the key of its purchase, for an owner with no app on this computer: the hub trades the key (feature `teams_claim`). |
| `take_backup` | `/ui/backup`, `/ui/backups/confirm` | A copy of the fleet into a file on this Mac, checked. |

### Setup

A new fleet, this Mac and the owner's phones.

| Tool | Route | What it does |
| --- | --- | --- |
| `which_hub` / `use_hub` | `/ui/state` | Which hub, on what authority; and point at one: only a number of the fleet's private network that this Mac's Tailscale shows as an online peer, for which this Mac holds an owner key, and which takes it. |
| `install_hub` | SSH, `hub.sh` (INSTALL-PROMPT.md A1–A5) | Install a hub on a server the owner names. It puts the server on the private network first (A2), with `authkey_file` for a server that this Mac's `cloud_step` made, and starts the install at the server's address there. Another server must be on that network before: the refusal gives the owner's own command, and `install_hub` then goes on with no key file. It changes nothing on a server where an install runs. `servers` is the owner's own choice, 1 or 2, and the tool takes no default ("How many servers a fleet starts with", below). `manager_name` is the owner's own name for the manager, which the tool gives to `hub.sh` (the same section). |
| `install_log` | SSH, `tail` | The install's own log, with the claim code read out of it. When SSH gets no connection to the host, because of the install's firewall, it reads the log at the server's address on the private network. |
| `claim_hub` | `POST /claim` | Prove this Mac's address. This is what grants the authority. Only to a number that a network step reported and that this Mac's Tailscale shows as an online peer, and only for this Mac's first hub or again for the hub that the server names, and only on the hub's own port: none while this Mac names another hub or holds an owner key, or a claim's key that waits, of another hub. |
| `owner_device` / `device_code` | `/ui/owner/devices[/<d>/code]` | Takes one of the owner's phones out. A new phone, a change and a code are the owner's own, in Add device on their computer: the hub refuses this server (since 28 November 2026), and always refuses `device_code`. |
| `setup_state` / `setup_show` / `setup_diagnosis` | the link to the running app | The program's own reads: where the setup stands in the app on this Mac; the app to the front on one of its pages; why the hub does not answer. |
| `prepare_problem_report` | the link to the running app | The program's own: the agent's text into the app's problem report form. It sends nothing: only the owner sends it. |

## How many servers a fleet starts with

It is the owner's choice, because it is the owner's money and the owner's risk. So `install_hub` takes it as
`servers`, with no default, and its refusal and its description give the agent both layouts in the words to ask with:

- **1**: the hub and the manager run on the one server, each as its own OS user. It costs the least. The fleet's vault
  is on that server, so a manager that breaks out of its OS user reaches every key of the fleet. `runtime` gives the
  manager's AI provider, one of those that `hub.sh` takes. The install then ends `NOT READY: runtime_signed_in` until
  the owner signs the manager in.
- **2**: the hub's server runs no agent. `install_hub` puts the word `FLEET_MANAGER_SERVER=later` in front of both runs
  of `hub.sh`, which the Mac app sets for each hub that it installs, so the first `team.json` has a manager with no
  server yet. After the install,
  `add_machine` adds the manager's server and `move_agent` gives it to the manager, with its AI provider.

The choice counts at a hub's first install: a later `install_hub` on that server keeps the fleet that is there.
Until 14 November 2026 `install_hub` gave `hub.sh` no word, so each hub that this server installed ran its manager on
the hub's own server, and the owner was not asked. A manager that started on the hub's server and moves later
(`move_agent`) leaves its OS user and its home on the hub's server: the hub's machine runs no server service that
could remove them. Nothing removes them yet.

**The manager's name is the owner's choice too.** `install_hub` takes it as `manager_name` and gives both runs of
`hub.sh` the option `--manager-name`, as the Mac app's first run does from its page "Name your manager". The rule is
`hub.sh`'s own: 2 to 26 characters `a-z 0-9 -`, a letter first, and none of the names that the fleet uses itself. A
name outside the rule sends no command, because the manager keeps its name once it has its server (the hub renames
it only before that, with `rename_agent`, on a hub that has the feature `manager_rename`). Capital letters,
and spaces around the name, do not count, as on the app's page: "Juno" names the manager `juno`. Left out, the
manager is named `manager`. The name counts at a hub's first install: a hub that is there keeps the name that its
manager has, and when that hub's own copy of Founderizer is older than the option, the install stops and its log
says so (then `install_hub` again, without `manager_name`). From then on, each tool that takes an agent takes the
manager by that name.

## A server at AWS, Azure or Google Cloud

Many companies have their servers there already (the owner, 21 November 2026: "we need this for launch
too"), so three tools make one new server at one of the three clouds, or read one that the company has
(`~/dev/founderizer-plans/teams-design-9-cloud-recipes.md`). They run the cloud's own program on the
computer of this server, with the login that the admin made there in a terminal (`aws login` or
`aws sso login`, `az login`, `gcloud auth login`). They never start a sign-in, they have no field for a
credential, and they make no call to the hub, to the release channel or to founderizer.com. So a
company's cloud admin who is not the owner runs them on their own computer with no authority at the
hub; the join is the owner's.

- **The recipe is data** in `owner_mcp.py` (`CLOUD_RECIPES`): each command as a list of words with
  places for values, the pattern of each value, the path of each fact in the program's JSON, the mark
  of each thing that the recipe makes, the words, the list prices and the vendors' pages. `CloudRun`
  reads it. Each value matches its whole pattern before it stands in a command, no command goes
  through a shell, and a fact that a later command needs (an ID of the cloud) is read from the cloud
  and checked against its pattern, never taken from a field.
- **The steps of a new server**: `cloud_look`; `group` (Azure); `firewall` (the server's own, with
  nothing let in); `server` (Ubuntu 24.04, about 2 GB, a disk of 30 GB, the one public key, no identity
  of the cloud; it costs money from that moment); `open_ssh` (TCP 22 from `ssh_from` alone: one
  address, `/32`, never a range); `check` (the Mac app's `ServerCheck` script over the admin's own
  SSH: stop, wait or ready; by `name`, it keeps the server's SSH keys as `made@<address>`: the key
  that its first SSH was shown, in a new file of its own with no other known_hosts, so no old line
  and no pattern line of the owner's own known_hosts counts); the join
  (`add_machine`, or `install_hub` for a hub; or the app's Add server, VPS, Other VPS); `close_ssh`.
  After the join, the server's own firewall lets SSH in over the fleet's private network, and from
  elsewhere only where rules that it had before let it in: `check` reads them (`ufw status verbose`,
  as root or with a sudo that asks for no password) and says whether they do, and where it cannot
  read them it says that they may. Its words also say when password login stays as it is after the
  join (the cases of `hubsetup.harden_ssh`). The Tailscale
  key never goes to the cloud: it travels as today, in `add_machine`'s `authkey_file`, and only to a
  server whose keys a `check` by `name` kept.
- **The one public key is this computer's own**: `ssh_public_key_file` passes only when its key is a
  key that the SSH agent holds (`ssh-add -L`) or the public half of a private key file of `~/.ssh`
  (`ssh-keygen -y -P ''`), in both programs, before any program of the cloud runs. ssh-keygen and
  ssh-add come from absolute folders of the PATH, with no shell and 10 seconds each. Of a file of
  `~/.ssh` with no .pub beside it, this code reads only its first 40 bytes, to see whether it is a
  private key; the key itself only ssh-keygen reads. A stranger's key would give the stranger SSH as
  root into the new server (the Door area's finding of 28 November 2026, A15). Two known limits: the file
  tools write at any path that the agent names (the known limit of the file tools, in the part on
  `claim_hub` above), so a steered session can put a stranger's private key into `~/.ssh`, and then this
  check passes for the stranger's public key; and a shell on this Mac can run the cloud's program with
  another key itself. Another known limit: only the
  agent of `SSH_AUTH_SOCK` is asked. A key that only another agent holds (1Password or Secretive,
  through `IdentityAgent` in `~/.ssh/config`) is refused, and its words ask for `ssh-add`, which
  cannot load it: then name the .pub of a key whose private half is a file of `~/.ssh`.
- **A known limit of the check by `name`** (the Door area's read of 28 November 2026): the server's
  address comes from the cloud's own program, signed in to the owner's account. At Google, a
  stranger can give that account the role of a viewer on the stranger's own project and label an
  instance there with the server's name, and the check would keep that instance's key. Today no
  recipe has proved (`proved` is none), so the check by `name` refuses at each cloud. Before a recipe
  proves, the check must take only a server that this Mac's own cloud_step made (a record on this
  Mac), and at Google only a project where the signed-in account is an owner.
- **A server that exists**: `cloud_look` with `instance` (it says when the server has a role, a
  managed identity or a service account of the cloud), `check` with `host` and `ssh_user`, the join.
  No step changes such a server in the cloud.
- **The mark**: each thing that the recipe makes carries its name and a tag or label
  `founderizer-server=<name>` (at AWS also the client token `founderizer-<name>`). A thing of that
  name with no mark is refused by name, and `cloud_remove` removes only a thing with the mark. A step
  whose thing is there with the mark runs nothing that changes, so a call that is sent again after a
  lost answer makes no second server.
- **The confirmation is the client's own question** before each call (OWNER-MCP-BOUNDARY.md, section
  7): `cloud_look`'s `next` gives the command, the change and the cost, which the agent tells the admin
  first.
- **A cloud is offered only after its live proof** (piece B3): a recipe with no `proved` date is
  refused by each of the three tools before any program runs. On 21 November 2026 no cloud has a date.
- **The program inside the app has the same three tools** (piece B2, `OwnerCloud.swift`): it reads the
  recipe from the table (`cloud_recipes`) and makes the same commands in the same order, with the same
  refusals and answers (the parity fixture holds each command with its files and its answer, and
  `OwnerParityTests` replays them). Where the two differ, the data says the program's words
  (`CLOUD_RECIPES["app"]`): the program has no `add_machine` and no `check`, because the app's own Add
  server page (Other VPS) reads the server and joins it, so its `next` names that page where this
  server's names the check. Its answers start with a sentence of their own: they came from the cloud's
  program, not from the hub. Windows has no admin MCP; in WSL the Python copy is the Linux case.

## The three things it cannot do without the owner

Not because a rule forbids it, but because each one is the owner's own hands on something this
server is not allowed to carry.

1. **Bring a new credential into the fleet.** The subscription token the shop issues for this
   fleet (`POST /ui/releases/entitlement`), the GitHub App's private key, a chat app's bot token,
   a vault login (also the one an agent asks for with `request_secret`, whose
   answer, `POST /ui/needs/<id>/secret`, only the app's secure form gives, once the value is in the
   vault; its decline carries no value, so `decline_secret_request` sends that one) and the
   Tailscale auth key itself. Each is the owner's account,
   the owner's money and the owner's liability (RULES.md, "Access that the fleet already holds"),
   and the value would have to pass through a tool. So the owner does these in the app, and this
   server hands out only what the fleet already holds. The Tailscale key is the one it touches,
   and only as the path of a file it never opens. The program inside the app has two tools for
   two of these, still with no value in a tool's field: `save_bot_token` for a bot token and
   `save_secret` for a new login or API key of the vault. Each takes the value from a file, a pipe
   or the clipboard of this Mac, and the app does the write ("The link to the running app").
2. **Finish a provider sign-in.** `sign_in_machine` starts it and `sign_in_code` carries the code,
   but the page in between is the provider's own, in the owner's own browser, under the terms on
   which Founderizer may host the unmodified runtime at all: each end user signs in through the
   vendor's flow, and the operator never collects or intermediates the credential. The agent gives
   the owner the link and waits for the code. Google's Connect is the same (`connect_google`, owner
   API 1.185): the tool opens Google's page in the owner's own browser, and only the owner chooses the
   account and presses Allow there; the code comes back to the tool's own listener, not to the agent.
3. **Be the owner on another machine.** The authority *is* the owner's Mac. An agent that runs in
   the cloud, on a worker or on anyone else's computer gets 403 from every owner route, and no
   argument to any tool changes that. The claim can only be made from the Mac that will own the
   fleet, so this server cannot grant itself the fleet from somewhere else — which is the point.

Two smaller ones worth knowing: a server has to exist and be paid for before `install_hub` can
reach it, and turning a new agent on waits for that machine's own setup check — the hub refuses
`activate_agent` until then and says exactly what is missing, which the agent can read and act on.

## Keeping it in step with the hub

This server is a client of the owner API, and the hub is built by several threads at once. So the one thing that
can go wrong is **drift**: the hub grows a route, a field or a value, and this file does not. It cannot be caught by
reading the file, because the failure is silent in three different ways, and each has a check of its own.

`owner_mcp.py` runs on the owner's Mac with the standard library and the published `owner-tools.json`.
The table gives the routes, fields and enums from `api/owner_schema.py`. Each route in `NOT_TOOLS` has a
reason for its exclusion. The checks compare the routes and the enums in `FROM_THE_HUB` with the hub.
In the source checkout, `selftest.py` also checks the generated files against the schema.

| What drifts | How it fails if nothing checks | The check |
| --- | --- | --- |
| A **new owner route** | The owner asks for it, the agent has no tool, and nobody knows the route exists | Every `ui_command` route of `hub.py` must be a tool here or named in `NOT_TOOLS` |
| A **new field** on a route that is already a tool | The worst one: `plain` and `with_base` send exactly the fields their own tuple names, so the call still succeeds and the setting is simply **not there** | Every field a route takes must be sendable by one of its tools |
| A **new value** of an enum | The agent is told the old values and refuses a good one, or sends a stale one | Every entry of `FROM_THE_HUB` must equal the hub's own constant |
| **New words** of a shell text that both run (`TAILSCALE_INSTALL`, Tailscale's install with its wait for apt's lock) | `add_machine` installs Tailscale in another way than the hub's join line and INSTALL-PROMPT.md B2 | The same check: the text is an entry of `FROM_THE_HUB` |
| A **tool nobody wrote down** | The owner never learns they have it, and the table below goes stale both ways | Every tool must be named in this file, and every tool the table names must exist |

**All of them run in `selftest.py`**, section 0, from the source alone — no hub, no network, nothing started. That is
the point: `selftest.py` is what a release runs, and nothing excuses a failure in it (COORDINATION.md rule 5). So a
thread that adds an owner route or a field **fails the release** until it has decided whether the owner's own agent
can reach it. `test_owner_mcp.py` has the same drift checks with their reasoning. Neither keeps a list by hand: both read
`hub.py`.

The second check is not hypothetical. It found four powers on `POST /ui/team/agents/<a>` that `agent_settings`
**named in its own description** and could not send — `screen`, `runtime`, `vault` and `vault_create` — which are
now `agent_settings`'s `screen` field and the tools `switch_runtime`, `vault_access` and `login_creation`. The third
found `repo: read|write` after the hub had gained a third level, `deploy`.

Each check is proved to fail: a route, a field and an enum value were each added to a copy of `hub.py`,
and a tool was taken out of this file's own table, and every check failed naming exactly what drifted.

## Checks

`test_owner_mcp.py`, 43 checks, against a fixture hub and never against a real fleet:

- **`Boundary`** — OWNER-MCP-BOUNDARY.md, held to the code that enforces it: no agent can be put on
  the owner's address, no owner device can take a machine's address, the owner's own computer cannot
  join as a machine, `grant_access` does **not** refuse this server by name (asserted on purpose, so
  the address gate cannot be quietly replaced by a blocklist of one file name), and the grant it
  makes is inert — the dangerous tools, called from an address that names no owner, all refuse.
- **`McpServers`** — the owner's own MCP servers through this server: a `command` server checked
  against a machine before anything is saved, then saved, renamed and removed; an entry the hub
  refuses given back in the hub's own words with nothing saved; and an entry that moved under the
  command as the hub's own 409 instead of an overwrite.
- **`FromNothing`** — the whole claim, end to end, with a real MCP client over standard input and
  output, the real claim listener of `hubsetup.py`, the real owner API of `hub.py` in process and
  the real `POST /join` for the machine that joins: claim a hub, read the fleet, add a machine,
  put an agent on it with its install job, and then read every page of the owner API. Also a goal
  said in chat, a Needs-you item answered, access granted and taken back with every other hold
  left as it stands, the pool's standing, and a copy of the fleet written to this Mac and checked.
- **`Install`** — the install's commands in the order `INSTALL-PROMPT.md` gives them, with a
  stand-in `ssh` that answers from a table, because no test provisions a server: the auth key on
  standard input exactly once and in no argument, the network step before the start, the read and
  the start at the server's private address and the port of its SSH, which the keys that the network
  step read check, a key file other users can read refused before
  any command, a host or user that would not be one argument refused, the claim code read out of
  the log, and an install that stopped given to the owner instead of worked around. While a call
  runs, a client that gave a `progressToken` gets a progress notification for the call at regular
  times, all before the answer; a client that gave none gets none. Each SSH asks the server for a
  sign of life every 30 seconds (`ServerAliveInterval`), as the Mac app's install SSH does. A call
  that the agent sends while another runs waits with progress and runs after it, and a ping gets
  its answer at once. A cancel drops a call that waits, so that it never runs, and it ends the
  progress and the answer of the call that runs, but not its command: that call starts no other step.
- **`Progress`** — `Calls` in this process: only a string or an integer token of a tool call asks
  for progress; a call has progress from its reading to its answer and none after it; the calls
  that are no reads of the lane run one at a time, in the order of reading, while a ping gets its
  answer at once; a cancel drops
  a call that waits and silences the call that runs, which finishes its step and starts no other
  command over SSH and no call to the hub; a claim that went through keeps the hub address also
  after a cancel; the type of an id counts; a batch gets one list of
  answers, and a cancel in a batch can name a request of the same batch; a client that closed its
  end stops the progress and not the call, and no other call starts; and `serve` returns at the end
  of its input only after the calls that it read. And `install_hub` and `add_machine`, which run
  alone, tell the agent to wait for their answer before it calls a tool of this server again.
- **`Lanes`**, **`SharedHead`** and **`RosterGeneration`** — the calls that run at the same time:
  only the four named reads, at most four of them, and a read is refused when 32 wait; a write runs
  alone and nothing overtakes it; a cancel reaches each lane; reads at one time share one read of
  the generation and the features; and a read that another change overtook is not kept. The
  program's own tests of the same rules are `OwnerLanesTests` and `OwnerSharedHeadTests`
  (`OwnerLanesTests.swift`).
- **`RootThroughSudo`** — `install_hub` (twice), `install_log` and `add_machine` run on the stand-in
  server of `test_hub_install.py`, as root and as a user who is not root: each root step is one
  `sudo -n -i -- /bin/sh -c '…'`, and `/bin/sh` (and dash) gets each program unchanged. A program
  that `sudo -i` would change goes as `eval` of a `printf` (`through_sudo`, the idea of the app's
  `InstallPlan.throughSudo`). Until 11 November 2026 root's login shell expanded take_line's "$t"
  to nothing, so on a server that had the code already the code did not move. The same server
  says no, too: a `sudo` that does not let the user in stops `install_hub` at its first root step
  with sudo's own words and nothing changed (`become_root`; `add_machine` stops the same way for a
  Linux server before the hub makes a code, and `install_log` instead of a read for ever), a step
  of the code that fails (git that apt-get cannot install, a fetch that git cannot make, a move
  that `may-take` refuses) stops it with that step's words before the install starts, and a Mac's
  join line runs whole as the Mac user that SSH reaches, never through sudo. Root on a Mac, and a
  kind that is not the machine's (`uname -s`), are refused before a code is made, and the answer
  says when a join did not run (a line that printed nothing) or ended with a failure. Until that
  day the agent read a sudo refusal as a missing repository credential, the install started with
  the old code after a refused move, and join.sh stopped each Mac line that this server ran as root.
  On a new server whose first updates hold apt's lock, the git step waits for the lock, as A3,
  `hub.sh` and `join.sh` do: the stand-in's `apt-get` holds the lock of dpkg as apt does. The git
  step's `apt-get update`, which tries the lock of the package lists once, gets up to 10 tries, 15
  seconds apart (since 11 November 2026). The step's SSH
  time-out is longer than that wait, and shorter than the 30 minutes after which Claude Code ends a
  call to a stdio MCP server that gave no answer and no progress. A Linux join line has the time of
  each wait of the join for apt's lock, one after the other, and of its work: join.sh's apt-gets
  that install, and the age install of the vault broker. A Mac's join line has 3600 seconds. A step
  that can change the server and that SSH loses (status 255) is said as a command that did not
  finish, not in the step's own words for a failure. A network step or a start step that fails stops
  the install with its own words. A command that does not finish in its time says what to do in the
  words of its tool: a join line, which writes no install log, does not send the agent to
  `install_log`. A Linux server that is not on the private network goes on it before the hub makes
  a code (B2): the owner's key file on the standard input of one root step and in no argument,
  `tailscale up` with the file that the step writes, the file removed after it, and a wait for
  apt's lock before each try of Tailscale's installer. The step starts tailscaled when it does not
  run. Its `tailscale up` has a time limit, and `--reset`: a server that an earlier join line left
  waiting for a sign-in keeps the settings of that line, which Tailscale does not let a `tailscale
  up` drop without `--reset`. On a server that is on the network already, the key stays on this
  Mac. Without a key file, `add_machine` stops in the words of B2, and a key that Tailscale refuses
  stops it in Tailscale's words; no code is made. Until 11 November 2026 the hub's line ran
  `tailscale up` with no key on such a server, and it waited for a sign-in that nobody saw.
  After the firewall step of the install, the stand-in SSH refuses a new session to the public
  address, and it knows the private address only by the keys that `install_hub` kept: `install_log`
  and a second `install_hub` still reach the server, at its private address, also when the agent
  gives the public address, and `hub.sh` reads no key. The first read goes to the private address
  only when SSH gets no connection to the public one, so a server that the owner replaced, and that
  still runs at the kept address, gets no install. When this Mac does not reach the private address,
  `install_hub` starts nothing; when neither address answers, `install_log` gives SSH's words at
  each. The kept keys are the ones that `sshd -T` names, with its port, and they count for the host
  that read them: a server cannot write a marker or the name of another host, and it cannot change
  the lines of another host. A server that says that it has another server's address makes those
  keys count for that address no more. A server where an install runs gets no second one, but a
  plan that still runs does not stop the install. Until 11 November 2026
  `install_hub` gave the key to `hub.sh`, and after its firewall step no `install_log` could
  connect, so the agent could not read the claim code.
- **`Refusals`** — a Mac that is not the owner's, a generation that moved, a `team.json` that
  moved under a command, the same `request_id` twice, and a field the hub refuses.
- **`NoSecret`** — no tool takes a secret, the credential-carrying routes are not tools here, a
  registered login in a message is refused and stored nowhere, and the sign-in code is in no row
  and no log line.
- **`SecretGive`** — a give of a secret, against the hub's own page of the vault, its own team
  and its own grant ("A give of a secret that would reach no server"). It is sent
  after one read when the page of the vault cannot judge (no such page, a read that the hub
  refuses, no central vault, no good reading, a newest read that failed) and for a secret of the
  pool. It is sent after the read of the team for a secret that the catalog does not have and a
  level that does not fit (the hub's own words come back), for a secret that an agent made, for an
  agent that the lines do not have, for the door, for the manager beside a worker, for a server
  without its pin or with another pin, for a grant signed for another agent of the same machine,
  and for a copy that the machine's vault holds. It is refused, and the fleet's list does not
  change, for a grant signed only for another machine, for a copy only in another machine's vault,
  and for a worker on a server that takes deliveries with nothing signed and no copy. A hub that
  does not answer the read of the vault, and a generation that moved two times there, send
  nothing. An end of a hold goes in the refused state with no read, and a give of a repository, a
  tool and a Google service reads no page of the vault.
- **`VaultReading`** — the page of the vault is data: each shape that does not say what the rule
  reads is no reading, and a reference is lowered from A to Z alone.
- **`Admin`** — the admin actions beside the ones `FromNothing` walks: a profile written as the owner and the
  agent's own notes read but never written; the reporting lines, so a worker reports to a lead; the entries of
  `team.json` (an account, a login's title, how a machine is reached) and one of the owner's own knowledge files
  added and removed; a person added with a handle, blocked and removed; a file sent to the hub, read back whole and
  kept; and the small switches — Pause all, the manager session, and a reload the hub refuses.
- **`Table`** — the table of the program inside the app (`--dump-tools`): every tool with the schema and the
  annotations that this server lists, a kind for each, the route and the fields of each tool that the table builds,
  each feature a name that every hub lists, the Swift tests' copy equal to the print, a path part from an argument
  escaped, the lock held for one command's request and never for a read, the first words to a client, and the page
  `devices`, which gives when a code ends and never a code. And the categories: each tool's words start with its
  category, the list stands in the order of the categories, a category that the list does not have stops the program,
  each map names each tool that its client can call, one time, under its category, and no other tool or page, and the
  instructions fit Claude Code's cut, with the rule of places before character 2,048. `selftest.py` section 0 holds
  each tool of this server and of the program to the heading of its category in "The tools", and the Swift test
  `eachListedToolStartsWithItsCategoryAndTheMapNamesItOnce` holds each tool that the program lists to the table's
  categories and map.
- **`Shape`** — an MCP client lists the tools, every page is a `GET` route `hub.py` really serves, and without a hub
  every tool says how to get one. And the three drift checks of "Keeping it in step with the hub" above, which are
  what answers "does it have all the admin actions" and keeps answering it: every owner route is a tool or is in
  `NOT_TOOLS` with its reason, every field of a route can be sent, and every value in `FROM_THE_HUB` is the hub's
  own. All three read `hub.py` and keep no list by hand, and all three also run in `selftest.py`, which a release
  runs.

**Live, 20 October 2026,** against a real fleet's own hub from its owner's Mac, with a real MCP client over standard input and output. `which_hub` said
`reads_owner_api: true`. Every read answered with that owner's own fleet: four machines, each agent's
repositories, the people, the chat apps, capacity, health (`ok: true`), the checks, the duties, the
owner's phone and the four profiles. `check_mcp_server` asked `mac-studio` about a program and **the
Studio answered for itself** (`missing`, "no notes-mcp on its PATH or in ~/.local/bin"), so the machine
half of that check is live on that fleet, which UI-API.md still calls not deployed. Three writes were
made and each was undone: an MCP server added (`f053582`) and removed (`bb07f77`); Pause all on and
off again; and a knowledge file added (`b2f3e8b`) and removed (`fb208c7`). The owner's catalog, Pause
all and knowledge files are exactly as they were, and nothing else on that fleet was changed.

**Not proved:** no Linux server was provisioned and no provider was signed in to, so the install's
`apt`, `git clone`, `hub.sh` and `verify` steps are proved as the commands the server sends and
not as a real install; and the claim is proved against `hubsetup.py`'s own listener on loopback,
not over a tailnet.

It adds no route to `hub.py`, no table, no feature name and no change to `team.json`, so it needs
no deployment: it is one file on the owner's Mac.
