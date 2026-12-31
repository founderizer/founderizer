# Security

Founderizer keeps the logins and the API keys of your agents. A security problem in it can let another person use
them. If you find one, please tell us privately first, so that we can fix it before other people know about it.

## Report a problem privately

Do not open a public issue, pull request or discussion about a security problem.

Report it with GitHub's private vulnerability reporting:

1. Open the **Security** tab of this repository.
2. Select **Report a vulnerability**.
3. Complete the form, and send it.

The form is also at <https://github.com/founderizer/founderizer/security/advisories/new>. Only you and the
maintainers of this repository can see the report.

Put this information in the report:

- The release or the commit of this repository that you tested.
- The steps that show the problem.
- What an attacker can do with the problem.
- A proof of concept, if you have one.

Do not put a real password, key or token in a report, also not one of your own. Use an example value.

## What happens after a report

1. We read the report, and we answer you in the report.
2. We examine the problem. If we need more information, we ask you in the report.
3. If it is a security problem, we make the fix in our own repository, we test it, and we publish it in a new
   release. This repository is a copy of our own repository (`README.md`, "Changes from outside").
4. After the release, we publish a security advisory in this repository. The advisory tells what the problem was,
   which releases have it, and which release fixes it. If you agree, the advisory gives your name.
5. If it is not a security problem, we tell you why in the report.

Please keep the problem private until we publish the advisory.

## Which versions get fixes

We fix only the newest release. A hub takes a new release from this repository, and only a release whose manifest
has a valid signature (`releases.py`). A fleet gets a fix when it takes the release that has it. A hub with a licence
of Founderizer Business also downloads one package of Business code from our release channel, and keeps and runs it only
when its SHA-256 is the one that the file `teams.lock` of the signed release's tree names. [VAULT.md](VAULT.md),
"How the vault's code is updated", tells how a release reaches the vault on each server.

## What this policy covers

- The code in this repository: the hub, the helper on each machine, the vault brokers and the central vault, the
  door, the installers and the owner's MCP server.
- The Mac and iPhone apps, and Fleet Vault for Mac, are in <https://github.com/founderizer/founderizer-apps>. Report
  a problem in them there.
- If you do not know which repository a problem belongs to, report it in either one.
- A problem in a service that a fleet uses, for example an AI provider, Tailscale or GitHub, goes to that service. A
  problem in how Founderizer uses the service goes to us.

## How the hub knows the owner's computer

The hub serves the owner's routes to one computer: the one that claimed the hub. It knows that computer by two
things, and a call needs both (`hub.py`, `owner_allowed`):

- **Its address** on the fleet's private network, which the claim proved with a one-time code of the hub's own server.
- **A key that the computer made** for that hub: 32 random bytes. The hub keeps only the SHA-256. The computer keeps
  the key in a file that only the owner's user reads, `~/.founderizer/owner-keys/<address>_<port>`, with the hub's
  numeric address in its name. The key only ever goes to that number: a program that calls its hub by a name looks
  the name up once, and sends the call that carries the key to the number that it got, never to the name again,
  and it follows no redirect with the key. Before a computer registers a key for a hub that it calls by a name, it
  checks that the name's number is an address of the fleet's private network that the hub's own server has, which
  it reaches over SSH with a known host key: whoever answers a name's lookup chooses its number.

**What the key guards against.** A VM or a container on the owner's computer sends its traffic out through that
computer, so the hub sees the computer's address. Such a guest has the address and not the key, and the hub refuses
it.

**What the key does not guard against.** A program that runs on the owner's computer as the owner's user can read the
file, as it can read the owner's SSH keys. A guest to which the owner gives the folder `~/.founderizer`, or the whole
home folder, can read it too. To the hub, each of these is the owner.

**Which hand sent a call.** Among the calls of the owner's computer, the hub tells the app's own screen from an AI
session through the owner tools and from another program by the label that each one sends (`X-Fleet-Client`,
`X-Fleet-Session`; `hub.py`, `request_hand`). A label is the client's own claim. So a rule by hand, such as a bind of an
outside identity that only the owner's own hand makes (UI-API.md 1.395, `outside_bind_allowed`), stops an AI session
that goes through the owner tools and an honest program. A session or a program that reads the key file and sends the
app's label with no session passes it, and so does a session with computer use that presses the app's own buttons.

**How a computer gets its key.** At the claim of a new hub, the computer sends the SHA-256 with the one-time code, and
the claim keeps it before it names the owner. On a fleet from before the key, Founderizer registers one by itself: the
hub writes a one-time value into a file of its own server, and the computer reads that file over its own SSH
connection to that server, as the user that owns the file and never as root. No call that has only the address
registers, replaces or removes a key. Until a computer has registered a key, its hub knows it by the address
alone: Founderizer says so in System status when it cannot register one, and a second claim on the hub's server
(`sh hub.sh --reclaim`) makes one.

## How the vault keeps secrets

[VAULT.md](VAULT.md) tells what the vault protects, how it protects it, what it does not protect, and what the owner
of a fleet must do.

## What a copy of the fleet holds

A copy of the fleet holds the hub's records, and with them the licence of a fleet that has Founderizer Business: a
bearer for Founderizer's own paid services for that one fleet, so that a restore needs no new claim.

No copy holds a key to the fleet's servers. A copy that the Founderizer app saves (Save a copy, and the copies that it
keeps by itself, in iCloud Drive unless the owner chose another folder) is the hub's own copy, as a copy from the owner
tool `take_backup` is: the hub's records and the sealed central vault. A copy that an older Founderizer app saved also
holds the private half of the fleet's owner access key, with no passphrase. With it, and a way to a server's SSH port,
its holder logs in as root on each Linux server of the fleet, the hub's own included, and root on the hub's server can
read every secret of the central vault, until the Mac's rotation retires that key: it runs by itself, once for each such
key, and the servers then refuse it and take no line of it back ([VAULT.md](VAULT.md), limit 33). Keep such a copy as
you keep the fleet itself.

## Who can read the owner's knowledge files

Since R15 (1 December 2026) the hub keeps the owner's knowledge files (`knowledge/owner/`) in its own store, and not on
the configuration ref: one row of the table `owner_knowledge` for each file, and its bytes in a blob of `blobs/` beside
the hub's records, sealed at rest with the store's own key (`atrest.py`, ChaCha20-Poly1305), which is itself sealed as
the hub's other files are (the central vault's key while the hub holds it, else the hub's own key file). At its first
start the hub moves each such file of the ref into the store and takes it off the ref in one commit
(`settle_owner_knowledge`); no checkout and no fetch of the ref gets one after that. These can read a file:

- an agent whose profile lists the file in its Knowledge files section, and the fleet manager, through the hub's tools
  (`read_knowledge`, `search_knowledge`), which ask that list first (`knowledge_usable`), or through its machine's
  helper with the agent's key (`GET /helper/blobs`), which asks the same list for the file's blob: a SHA-256 alone
  opens nothing;
- a person whose conversation with such an agent runs with that agent's own tools (a role with tools on, and access
  that is not narrowed), through that agent;
- an app that the owner connected with read access (the current text of each file);
- whoever holds a copy of the fleet: the copy holds the current text of each file, not its earlier texts;
- root on the hub's machine, which can read the store's key.

Known limits (R15):

- Each earlier text of a file stays in the history of the configuration ref, as it was on the day that the hub moved
  it, and the commit that took the files off names each one and holds its last text: the move rewrites no history (the
  owner's question of section 4.2 of the knowledge store's design, a one-time cleanup, is still open). Whoever fetches
  the ref gets that history: each machine of the fleet with its key (the design "Only the fleet's own machines read the
  configuration ref"), each agent that has a shell in its own checkout, and, on a hub before that design's step (c), any
  program that reaches the hub's git service (port 9418), which has no sign-in.
- A hub of before R15 that runs again (a rollback), or a restore of its copy on such a hub, writes owner files to the
  ref again, and they stay in its history. The next start of R15 takes them off again, and never takes a text of the
  ref that it took in or off before over the store's text or over a file that the owner deleted.
- A file whose name no hub write makes stays on the ref, and the hub's output says how many.
- The hub's records (`hub.db`) hold the text of each owner file that `search_knowledge` read, in its search index
  (`knowledge_fts`), for as long as the store holds that text. The owner's change or delete of the file takes the text
  out in the same write, with each of its words (the index merges its parts), and each start takes out a text that the
  store no longer holds (a hub of before 6 December 2026 kept them). A done `read_knowledge` or `search_knowledge` call
  keeps only the first line of its answer (`calls.detail`), and the first start of that version cut the calls of
  before. After a delete, the records still hold: the write-ahead file until SQLite starts it again, the reading
  agent's own session records of the call (until 90 days after its task ends), and the manager's one-line summary of
  the file (`knowledge_summaries`).

The names of these files are not private: the profiles and the repository's history name them.

## Who can read a task's delivered files

Since R15 (1 December 2026) the hub keeps a task's delivered files in its own store, sealed at rest as the owner's
knowledge files are (a row of `task_output_files` for each file, and its bytes in a blob), and never on the
configuration ref: no checkout holds another task's folder. A task delivered before R15 keeps its files on the ref,
where each agent that has a shell holds them in its own checkout, and the hub reads them there until the task sends its
folder again. A session reads a task's folder with the fleet tool `read_output`, through the hub, and a session with a
shell can fetch its files with `fleet.py fetch-output` through its helper, with the agent's key, by these rules
(`output_reader_open` and `task_files_readable` in hub.py):

- No session reads the files of a task of a person's narrowed conversation, or of a task of an agent whose Shell box
  is off.
- A session that no person drives reads the files of every other task of its own fleet. Until R15 this rule equaled
  the checkout; since R15 it is the hub's own rule, and its narrowing waits for its own design.
- A session that a person drives (a task that a conversation opened, or a part of one at any depth; a conversation's
  own window with the agent's tools reads as its open conversation task, and a closed or a narrowed window has no
  `read_output`) reads only the tasks of its own conversation and their parts that its agent took part in: a part that
  another agent took on, and that its agent took no part in, stays closed. It never reads a task that the owner asked
  for in their own chat. Such a session's shell can still call its helper's routes with the agent's key, which read
  by the rule of a session that no person drives, so this rule is defense in depth only.

R15 keeps other tasks' folders out of the checkouts, and leaves the rule of a session that no person drives as it was:
its narrowing is open work of the area Hub core, and needs its own design.

A copy of the fleet (`GET /ui/backup`, the owner's computer only) holds the plain bytes of up to 10,000 of the tasks'
delivered files of the store, 1 GiB at most, the newest tasks first, beside the owner's knowledge files: also those of a
narrowed pair's task and of a Shell-off agent's task. So whoever holds a copy reads them all, whatever these rules say,
as whoever holds a copy reads the records. A copy is the owner's, and the hub keeps none (`copy_folder`).

Known limits, each for the lane that owns its part (28 November 2026):

- Since this release, which brings `read_output`: the Shell box is read at the time of the read, not as it was when
  the task ran, and the task of an agent that left the fleet reads as one whose Shell box is on. Since R15 a Shell-off
  agent's delivered files reach no checkout (the gap of H7 that the follow-up piece `contact-reads-2` was to close in
  `deliver_outputs`); the files of its tasks of before R15 stay on the ref.
- Since `follows` came to `create_task` (the repository's first commit, 9 October 2026) and to `open_work` (27 October
  2026): a task that follows another one carries the earlier task's title, done-when line, result, check note, notes
  and what it sent outside (`warm_follows`, the start's Follows line, `see_earlier_work`) into a session that a person
  drives, also of a task that the owner asked for in their own chat or of another person's conversation.
  `create_task`'s `follows` checks only that the task exists and is not a narrowed pair's: a session that a person
  drives, of a lead, can make a part that follows any task of the fleet, of any agent, open or finished, and that part
  is driven by the person too (a worker's driven session gives no peer task: peer_task_refusal).
- Since 27 October 2026, when `t_start_task` gave each task that the owner asked for in their own chat the first words
  of its details ("The owner asked for this in their own words, in", in an older form before 3 November 2026, and
  since 30 November 2026 the openings of an AI session's, a program's or a connected app's message and of a chat
  app's forward, `HISTORY_CHAT_TASKS` in hub.py): a task reads as the owner's by those words, which a session that a
  person drives (`open_work`) and any agent (`create_task`) wrote too until 30 November 2026. Since then
  `admit_task` refuses them for each task that `start_task` did not open (`chat_opening_refusal`, also in
  `check_task`, `open_work`, `save_trigger` and a rule's run), but a task of before that holds them still reads so
  in the history and in the apps' Task page; the people's labels also read `start_task`'s receipt
  (`owner_chat_task`).
- Since 27 October 2026, when the history tools came to a session that a person drives, and on main today:
  `read_history` and `search_history` give such a session every record of its agent's history except a narrowed
  pair's rows and the owner's chat: the agent's other conversations with their messages, other people's conversation
  tasks with their results and notes, those tasks' session steps (TR records), wake-ups and cases. Only the people's
  labels apart (B5) will narrow it.

## Removing files of a finished task

The manager alone can take named files of a finished task out of the hub's store, with the fleet tool `remove_outputs`
(`outputs_remove` in `hub/task_outputs.py`); no session of the manager that a person's conversation drives has it. The
hub deletes the rows of these files and then their bytes, and keeps no way back: a call without `why` changes nothing
and shows what a removal would take, and that look is the only safety. So the answer of each look has a code of its own,
and a call with `why` gives back the code of the look that its caller read: it takes a file only when that look, at the
same task, showed it with the same SHA-256; else it removes nothing and asks for a new look. A code is good for one
removal. The hub keeps these looks in memory, the newest 20 of all tasks together, and none over a restart. A look and
a removal also work where `read_output` keeps the files from the manager (an agent with its Shell box off, a sealed run,
a review pair, a redacted fault): a file with a customer's data or a leaked key must be removable whoever made it, and
the tool shows the size and the SHA-256 of the files that the caller named, and never their content.

For each file the hub keeps for good its task, SHA-256 and size, when it was removed, by whom and why
(`task_output_removals`), and never its name. The reason is checked for keys as an agent's memory is (`PATTERN_FIELDS`
in `hub/scrub.py`): a marker takes the place of a key that nobody registered, and the owner is asked to replace that
key. The record of the call keeps only how many names it had, and how long its reason and the code of its look were, so
that the removal of a person, which clears the reason for their tasks, leaves no second copy there.

From then on the task's folder takes no files that come late, because they are the agent's folder of before the removal.
Bytes that another task's file or an owner's knowledge file holds too stay for those, also while the hub saves that
owner's file (`commit_kit_file` pins them until the row names them). Bytes that a copy of the fleet reads at that
moment, or that a helper sent in the last 30 minutes, or that the disk does not let go, stay on the hub's disk for now:
the answer counts them, the hub tries again by itself about once an hour, and nobody reads them under the removed file's
name meanwhile. A name that can mean two files of the folder is refused, and nothing is removed.

A removal does not reach:

- Copies of the fleet that were made before. The Mac keeps the newest 7 of its automatic copies, so the file leaves
  them as newer ones take their place; a copy that somebody saved by hand keeps it. A restore of a copy of before the
  removal brings the file back, and the hub then has no record that it was removed.
- An image or a snapshot of the hub's server at its provider, until it is deleted there.
- The folder `outputs/T-<id>` on the agent's own machine, and each copy of the file that a session fetched
  (`read_output`'s download line, `fleet.py fetch-output`).
- The step records of the sessions that wrote or read the file, which `search_history` and `read_history` show until 90
  days after that session's task ended (`RAW_KEEP` in `hub/sweeps.py`).
- The same content in another place: a file sent with `attach_file`, a page, a message, or the words of a result.
- The file's name in older records, with no end date: the arguments of earlier `read_output` calls, the hub's log line
  of a download, and the hub's line to the requester that lists the files of a delivery. The step records of the
  manager's own session that made the removal hold its whole call, with the names and the reason, for 90 days.
- The git history of the configuration ref, for a task delivered before R15.

A key or a password that a removed file held must still be replaced: whoever read the file may still hold it.

## Text from external tools and web pages

The helper starts the fleet's external MCP servers through `tool_proxy.py` on
Claude Code, Codex, Grok and OpenCode. It checks JSON field names and values
in tool results, notifications and errors. It filters stdout and stderr from
local servers. It can drop a diagnostic if the runtime leaves stderr full.
The MCP frame limit is 16 MiB. A large frame fails its call. The next frame
can still pass. The hub checks its own results. On a filter fault, the hub
withholds the text, records the fault and fails an outbound chat item.

A session with a page grant uses the local `fleet_web` MCP server. This
includes Codex app-server tasks. The reader checks the host list at each
redirect and checks all DNS answers before it connects. It connects to a
checked address and checks the HTTPS certificate against the requested host.
It asks for identity encoding and refuses an encoded response. Each page has
a 4 MiB limit and a 60-second limit for the whole read: the lookups, the
connections, the redirects and the body. At that limit, at a cancellation or
when the runtime closes stdin, a timer shuts down the page's socket. It converts
HTML and XML to plain text, decodes character references and filters the
result. Error pages use the same checks. WebFetch returns up to 40,000
characters per call. The next offset refers to the same page text if the
source has stayed the same. An older helper still reads pages with the
runtime's own tool, and the hub's start text then describes that tool.

The agent's host list applies to page reads. Owner-configured MCP servers
can reach their own API hosts, local services and package registries. The
helper passes each remote URL and bearer to its MCP bridge through
environment variables. In a locked session, the bridge connects only to
public addresses of the server's host. In another session, it can also reach
the owner's internal HTTPS servers. The proxy never changes a JSON-RPC id. It
refuses a request whose id it would have to change, and a message from a
server with such an id matches no request. A cancelled remote call stops its
wait at once, and its late reply does not reach the runtime. The proxy reads
stdin on its own thread and writes stdout on another, so a slow page, a slow
server or a full stdout pipe never delays its exit after stdin closes. When a
local server exits first, the runtime still gets each complete frame.

Claude's result hook checks its matched built-in tools. If a failed tool
returns hidden text, the hook stops the turn. Claude can keep the original
failure in its transcript and read it again on a later turn. Built-in shell
and file results and native web search on Codex, Grok and OpenCode bypass
this filter. The four-runtime checks cover the fleet's MCP servers and
WebFetch. Visible text from those tools still comes from their sources.

## Commits on the configuration ref that the hub did not make

Only the hub writes the configuration ref, but any program with the hub user's rights on the hub's machine can push
to its bare repository. When the hub finds a commit there that it did not make, it puts its own files back over it
with one commit of its own, at once (the tick looks at the ref each minute, and each write and each release run looks
too). Every machine moves to that commit by a fast-forward, also one whose helper took the other commit, and then
runs the hub's files again. A commit forced onto an older commit of the hub's gets the hub's newest commit as the
second parent of the hub's commit, so every machine and every later write still moves forward. The hub tells the
manager once for each such tip, and the manager decides whether the owner must know.

The other commits stay in the ref's history for good: no code moves the history back, so their authors, their
messages, any line that they forge and their objects stay. That means:

- a reader of the history sees such a commit as it was written: its author, its date and its message are what its
  writer set. The authors that the history of a knowledge file shows for such commits are false;
- a skill's gift mark: the hub's commit names each such commit that carries a `Fleet-Given` or a `Fleet-Passed` line in
  a `Fleet-Passed` trailer, and the readers of gifts take no line of a commit named so. The hub reads `Fleet-Passed`
  lines only from the commits in its own record of these commits, and keeps what they passed for good; a helper reads
  them only from a commit with their author mail and subject, from new to old, and a commit that a newer one names
  carries nothing. So a commit that copies that mail and subject can take a mark away from a real gift in a helper's
  list of skills until the hub's commit comes (about a minute); the hub's own refusals of a write over the owner's gift
  never read it. No message that the hub writes for a person or an agent can hold such a line: the hub refuses its own
  message if one does;
- every machine's fetch takes the objects of such commits, and they stay. A writer that pushes large commits again and
  again fills the disks of the machines, each time anew. The manager reads a size alarm for each new tip that adds more
  than 64 MiB, or whose objects git cannot count, so a disk that fills shows by its first steps. The hub's commit names
  each commit that a reader of gifts takes, with no cap (a commit that it does not name carries its forged gift line),
  and the hub's records keep each name for good: a writer that pushes many such commits grows those records and the
  message, and the manager reads a size alarm when one commit names more than 1000;
- between the push of such a commit and the hub's commit (at most about a minute), a helper that fetched the ref can run
  a session on its files. After Release's helper follows exactly the hub's own commit (`config_head`), it never does,
  and the start's steering hashes can carry the gift marks themselves. Every checkout, the helper's and the hub's own,
  refuses a move that brings a new name which a Mac's disk holds as another name of the tree (case, the form of
  letters), so such a commit writes no file over another on a Mac; a pair that a fleet held from before still takes an
  edit of either name. A move that removes one name of such a pair removes, on a Mac, the one file that both names
  share, and the mover then writes the kept name again from git; on a hub whose own disk ignores case, such a pair
  leaves the checkout changed, and each write stops until a person on the hub's machine removes one name. The manager
  reads of each such pair, so that the owner keeps one name;
- the hub serves its own commit beside the configuration ref as `refs/fleet/config-head` (a direct ref that only the
  hub's code writes, after each move of its checkout, at its start and at its look each minute), so that root's vault
  program on a joined server can take a release of `vault.py` from the hub's own commit and not from the ref's tip,
  which another writer moves. Before each read, the hub removes what stands in place of that direct ref (a symbolic
  ref, a link at it or at `refs/fleet`, a file of another kind or of another user), which would otherwise follow the
  tip. The ref names a commit that the hub runs or ran, not always the newest one: after a write that git refused,
  after a move of the checkout while no hub ran (until the start), for the milliseconds after a move, and after a
  restore, which can name an older commit. That ref is only as safe as the hub's own user: a process that runs as that
  user can point it, and `config_head` (the hub checkout's HEAD), at a commit of its own, as it can move
  `refs/heads/config`, because it can write the hub's checkout, its bare repository with each folder in it (a link at
  its `refs/` moves `refs/heads/config` too, and the hub does not look there) and its records. No form of the ref
  keeps such a process out. The defence is that nothing else runs as the hub's user: the hub holds an agent that does
  and tells the manager again while nobody acts, and its health warns while the manager runs as that user;
- a helper reads the gift marks of its list of skills from its own checkout's git folder, which the agent's session
  can write: only the hub's own refusal of write_skill over the owner's skill keeps that skill, and the list can mark
  it wrong.
- the hub's own git calls (its writes, its restores, a release run with its probe, its file route and its checks,
  and the moves of its checkout) read no gitconfig of the hub's OS user and no ssh configuration of it, and run no
  hook: the global gitconfig is the null device, no hooks path, attributes file, fsmonitor program, signing,
  alternate refs command or automatic gc and maintenance is set on each call (the hub packs its checkout and its bare
  origin with git maintenance's loose-objects and incremental-repack tasks, which need git 2.29 or later), no object
  comes from a promisor remote (`GIT_NO_LAZY_FETCH`, which git 2.45.0 and later and the fixed releases 2.39.4, 2.40.2, 2.41.1,
  2.42.2, 2.43.4 and 2.44.1 read: an older git fetches an object that a repository lacks from the promisor remote of its config), the clones take no
  template, a push to a repository on this machine names a receive-pack with
  no hooks, no alternate refs command, no automatic gc (whose `gc.recentObjectsHook`, a program, git has since 2.42)
  and no lazy fetch, which refuses the branch of a work tree, and ssh runs with no configuration file (`ssh -F /dev/null`, but for a `GIT_SSH_COMMAND` that the hub's own
  service sets). The hub's own git calls run git and what git starts from the system's folders
  (`/usr/local/bin:/usr/bin:/bin`); a release run's checks (`selftest.py`, `fleet.py verify`) keep the service's
  `PATH`, whose first folder (`~/.local/bin`) is the user's own. The hub's git service (git daemon) runs with no
  gitconfig either: `fleet.py service git` writes its unit so, and the hub's first start on this code writes the unit
  of an earlier release again and ends every process of git daemon, connections of before included. A unit that is
  somebody's own (a text that no release wrote, a drop-in file, a link) keeps its text, and so its git daemon reads
  the user's gitconfig: the hub's log says so at each start. The hub's writes are git's plumbing with no clone
  (hash-object and commit-tree, then update-ref of the bare repository, or a push to an origin that is no
  bare repository of this machine), and its undo of a cut write is a commit-tree of the tree before it: each one takes
  the tree and the parent that the hub gives it, reads git's own objects (no ref of `git replace`), and runs no hook.
  So an `ssh` Host alias, a port or a key of `~/.ssh/config`, a credential helper and an `http.proxy` of a
  gitconfig reach none of the hub's fetches and pushes. This guards against a narrow party: a session that can write
  the hub user's `~/.gitconfig`, `~/.config/git/` or `~/.ssh/config`, and nothing else of that user. One that can
  write the hub's records (`~/.fleet`), its checkout or its bare repository, a `.pth` file of the user's own Python
  site (the hub runs as `python3 -m hub`, which reads them), `~/.local/bin` (the first folder of the service's
  `PATH`), or `~/.config/environment.d` (which can set `GIT_SSH` for the hub's service) changes what the hub runs and
  writes in any case, which no check of the hub's stops; and the checkout's own `.git/config` still runs code at
  git's reads of it (a filter driver, an include, `remote.origin.uploadpack`). The origin of the hub's checkout is a
  path of the hub's machine (the installer's form), an address over ssh with what the address and ssh's defaults
  give, or an `https://` address that needs no credential and no proxy of a gitconfig: an `https://` origin with a
  credential helper is not supported;
- the floor of the hub's own commits (the commit that the hub checkout holds at the first start of this code) trusts
  what that commit holds: a forged Fleet-Given line in a commit below it stays a gift mark, as before this code. A data
  write of the hub's own whose push landed and whose fast-forward a restart onto this code cut is above the floor and
  in no record: the hub restores its files over it and tells the manager of an intrusion, and the write can be made
  again. The floor moves only on git's own answer that it lacks the floor's commit (a log line says so); a copy
  restore keeps the copy's floor where git here has it and it is the lower one. A push of the hub's that git refused,
  and an id of the record that git still lacks after a copy restore, leave the record of the hub's own commits;
- a restore of a backup copy carries this machine's records of the hub's own commits, its restores and the commits
  that they passed. When the records that it replaces cannot be read as the copy is taken, those records are lost
  without a word: a restore made after the copy then reads as another writer's commit, and a Fleet-Given line that it
  passed counts again until the hub restores over it once more.

## An agent's own browser on a Linux server

Each agent with its Shell box and its Browser box on a Linux server has a Chrome of its own (build plan 04). The
fleet's own nftables table lets only the agent's user, the vault's broker and root reach its DevTools port on that
server, and closes each port of both ranges that no agent holds; after a flush of the ruleset by hand, that rule has
a gap of one reading of the server (at most five minutes). The vault signs the agent in there, and the end of the
agent's use of a login clears the sites of that sign-in in that browser within a minute while it runs, else at its
next start. The agent's screen offers no shared memory (Xvfb's MIT-SHM is off, and x11vnc runs with `-noshm`).
Before 21 November 2026 it did, and Chrome kept its window's picture in a memory segment that another OS user of
the same server (another agent with a shell) could read and write (measured on a throwaway server); a browser
that ran when the change arrived keeps its old screen until its next start. The screen keeps its abstract socket
name, which X clients try first: another OS user that binds the name of a display before the agent's screen starts
does not get its clients, because Xvfb (21.1.12, `-displayfd`) takes no display whose name another user holds and
chooses the next one (measured on 21 November 2026 on a throwaway server: with the names of displays 0 and 1 held by
another user, it took display 2, and nothing reached that user). What the agent's own programs
can still reach in its own browser (a filled field, the vault's script, the browser's cookies) is item 26 of
[VAULT.md](VAULT.md), "What the vault does not protect": a copied session works until the site ends it, so after a
grant's end the owner's step is the site's "sign out everywhere" or a new password.

The live view of a browser task on a Linux server (build plan 04, S7) shows the agent's own screen as it is: the page
in its Chrome, a field that a page shows in clear included, as the live view of a Mac shows that Mac's screen. Who sees
it: the owner, in the Mac and iPhone apps, while the task's page is open (the frames go through the hub, which keeps the
newest one in memory only, for 8 seconds after the last look), and the agent's own programs, which can read their own
screen at any time. No other agent of the server sees it: the screen has a key of its own and no shared memory (Xvfb
starts with `-extension MIT-SHM`, x11vnc with `-noshm`), and the capture connects to the screen's socket file only,
reads it only where the kernel says that its X server runs as the agent's own user, and only while its Chrome is this
task's. The frames come from a program of the agent's own user, so an agent that turns
against the owner decides what they show, as at a take-over (below).

At the owner's Take over (UI-API.md 1.225), the agent's helper shares that browser's screen with `x11vnc` on loopback
and the agent's screen-sharing port, for one viewer, with no shared clipboard, and with a new one-time password at each
press; only root and the server's worker user reach that port, so the owner's Mac opens it through its own SSH tunnel
as root. The password is in no row and no log line of the hub, it goes to the owner's Mac app only (never to a phone),
and the app keeps it nowhere. The helper refuses while a page of that browser is an AI provider's site.

What this does not protect: `x11vnc` runs as the agent's own user, so those settings hold for an agent that does not
interfere. An agent that turns against the owner (a page that took over its session, for example) can replace that
server with a program of its own on the same port, and then it decides what the owner sees, and it reads what the
owner types and clicks. A live check on 19 and 20 November 2026 measured two more things on one Mac (macOS 27.0.1,
Screen Sharing 7.0): the clipboard, and a sign-in that Screen Sharing keeps for 127.0.0.1 (another Mac's). It opened
the take-over's address as the app does, against a stand-in for such a program on 127.0.0.1, at port 5901, where that
kept sign-in has the same server, port and protocol (not the same user: the address names `takeover-<agent>`).

- A program that answers as `x11vnc` does (the viewer then speaks RFB 3.3, with VNC's own password) gets only an
  answer made from the address's one-time password, and the owner's clipboard does not reach it: Screen Sharing makes
  Use Shared Clipboard, Get Clipboard and Send Clipboard unavailable for such a server, and the stand-in got no
  clipboard text at the open, after a click into the window, or after the clipboard changed.
- A program that offers only Apple's older sign-in (the one of macOS 10.12 and earlier) in Apple's protocol makes
  Screen Sharing warn first ("could not verify the authenticity of 127.0.0.1:<port>", with Cancel and Continue).
  After Continue it got the address's user and one-time password and never the kept sign-in: 9 sign-ins on the
  connections after two presses of Continue, with no new warning. What such a program gets after that sign-in was
  not measured. Offered in RFB 3.3, that sign-in gets nothing: Screen Sharing closes the connection. In Apple's
  protocol, a program that offers only VNC's own password gets no answer, and one that offers no sign-in gets "the
  viewer and server are incompatible".
- When the program refused the first sign-in, in both ways, that sign-in carried only the address's credentials, and
  Screen Sharing tried no other sign-in and asked for none (the stand-in listened on for 16 and 55 seconds).
- None of the nine test passwords was in Recent Items > Servers, Screen Sharing's files, the names of the login
  Keychain's items, or the default, error and fault lines of the system log of the minutes of the runs, as the log
  stores them. Screen Sharing keeps the address with its user and no password
  (`vnc://takeover-<agent>@127.0.0.1:<port>`).
- Not measured: Apple's newer sign-ins, and an offer of more than one sign-in; Screen Sharing's own later choice of
  VNC's password in Apple's protocol; a server in RFB 3.3 that offers no sign-in; a program that answers as `x11vnc`
  does and changes later in the session; text that a server puts into the owner's clipboard; Apple's protocol after
  the sign-in; macOS 15 and 26; a fault in Screen Sharing itself that a server's data could use.

On a Linux agent's screen the Mac app also checks the program's first line. Screen Sharing's own connection goes
through the app, which reads the 12 bytes of the greeting on it and passes the connection on only when they are
`x11vnc`'s (version 3.8 of the protocol, the only one that the fleet's `x11vnc` sends); the app's check before Screen
Sharing opens reads them too. Another
greeting closes that connection before Screen Sharing reads a byte, and the card says so, at once when the app's check
meets it and at the next press when only Screen Sharing's connection does: stop the agent's task, and treat the logins
of its browser as exposed. So Apple's greeting, the measured way to Screen Sharing's warning "could not verify the
authenticity", no longer reaches Screen Sharing from an agent's port. What a program that greets as `x11vnc` does can do
after its greeting is in the list above, and the owner's rule below stays: Cancel at each warning. If Screen Sharing
says "Connection failed" at a take-over of an agent on a Linux server, the owner presses Take over once more: the card
then says whether another program answered. A Mac's own screen is not checked.

So at a take-over of an agent on a Linux server, Screen Sharing opens the agent's screen with no question. If it shows
a warning, a question or a sign-in window there, the owner presses Cancel (or OK where that is the only button) and
types nothing in it. The warning that
it could not verify the authenticity, or a sign-in window, means that the program on that port is not the one that
the helper started: the owner then answers the card in words (not with "Done"), does not press Take over again, stops
the agent's task, and treats the logins of its browser as exposed (the site's "sign out everywhere" or a new password,
as above). At every take-over, a Mac's too, the owner presses Cancel at the warning that Screen Sharing could not verify
the authenticity and then takes the same steps (on a Mac it means that Apple's server does not hold the port), never
types a password, a key, a card number or a one-time code on the agent's screen, never uses a
passkey or signs in there, and copies no password, key or other secret before or during it. An agent asks the owner
for a CAPTCHA only (`TAKEOVER_TITLES` in `hub.py`). On a Mac the other end is Apple's own server, while it holds that
Mac's Screen Sharing port: Screen Sharing can ask for the sign-in of that Mac's account, which goes to that server and
not to the agent's screen, and its shared clipboard reaches the agent's Mac too (an open point of the take-over). The
agent's session gets the owner's answer only after the sharing has stopped, which holds for an agent that reads its
messages with `read_messages`.

## A task session's box on a Mac

On a Mac, every session of an agent runs as the agent's one desktop user. So each task session starts in a Seatbelt
profile of its own (`/usr/bin/sandbox-exec`, architecture plan R21), and only after a self-test of the box on that
Mac has passed — with one narrow exception approved by the owner on 2 December 2026: an open (shell-enabled on both
the task and agent config), non-runner, non-closed Mac browser task (`needs="browser"`, with no separate Fleet
step/MCP browser server) of a runtime with `browser_tabs` (Claude Code with `--chrome`) starts outside the Seatbelt
box, because Claude Code omits Claude in Chrome when `CLAUDE_CODE_OAUTH_TOKEN` is set and the Seatbelt profile closes
Chrome's native host (`fleet.py`). Before that unboxed start, `drop_window_links` still strips any symlinks left by
earlier boxed attempts at the window's runner folder, log ring, or outputs. The cost of this exception is that such an
unboxed browser session can read every Mac desktop path listed below (fleet keys, vault socket, Keychain, browsers,
and other windows' files). Every other Mac task session — non-browser tasks, app-server runner tasks, Codex browser
tasks, shell-off or closed browser tasks, and tasks using a separate Fleet browser server — stays inside the box. In
the box, a task session cannot read, write, link, clone or move the owner's Founderizer folders
(`~/.founderizer` and `~/Library/Application Support/Founderizer`, with the socket of the owner's tools, and their
`-dev`/`-Dev` copies of a development build), Fleet Vault's store and this Mac's vault socket
(`~/Library/Application Support/Fleet Vault`, `~/Library/Application Support/AgentFleet`), or connect to a socket
there, the fleet's keys (`~/.fleet/keys`, `age.key`, `bws-token`, `server.key`), the folders of the conversations,
`~/Library/Keychains`, the cookies, Chrome, Safari, the records of the agent's other sessions, the files of another
window in `~/.fleet/sessions`, or another window's runner folder (`~/.fleet/runners`) and log (`~/.fleet/logs`). It
cannot write, link or move these files and folders, which a program outside
the box runs or reads later:

- the LaunchAgents (`~/Library/LaunchAgents`) and the files of a login shell (`.zshrc`, `.zshenv`, `.zprofile`,
  `.zlogin`, `.bashrc`, `.bash_profile`, `.profile`);
- Claude Code's user settings (`~/.claude/settings.json`, and the one in `CLAUDE_CONFIG_DIR`) and its installed
  versions (`~/.local/share/claude`, `~/.local/bin/claude`);
- Codex's settings, hooks, instructions and the variables of its starts (`~/.codex/config.toml`,
  `~/.codex/hooks.json`, `~/.codex/AGENTS.md`, `~/.codex/AGENTS.override.md` and `~/.codex/.env`, and the same in
  `CODEX_HOME`) and its installed releases (`~/.local/bin/codex`, `~/.local/bin/codex-code-mode-host` and
  `~/.codex/packages`, also in `CODEX_HOME`; a link is closed at its target too);
- the programs that the fleet installs (`~/.fleet/runtimes`, `~/.fleet/programs`);
- `~/.local/bin`, whole, and Homebrew's folders (`/opt/homebrew` and `/usr/local`): they come first on the helper's
  `PATH`, and the helper runs `tmux` and `git`, and the renewal of a Claude sign-in runs `security`, by name, outside
  every box. A session still runs the programs there, but installs none there (`brew install`, `uv tool install`,
  `pipx install`);
- the server service's settings (`~/.fleet/server.json`): at each start the service sends the server's key to the
  `hub` address in that file, and it takes no address that is not a hub's (`server.py` `load_conf`). The service
  writes the file through a new file with a name of its own, so a link that a session leaves in `~/.fleet` takes
  nothing.

It cannot reach or move the helper's tmux sockets either. A task's runner runs in its box, with Claude Code or Codex
under it, and reads and writes only its own control folder and log there (architecture item R18): so no task session
gives the owner chat, the manager or another task a line through its inbox, which is the helper's way to a window, or
reads what another session did. A session can leave a symbolic link at a name of its own (its control folder, a file
of its log, its outputs, its task's folder or its `TMPDIR`), but the next box of that task names those names as they
are and never what a link points to, which stays closed; the helper removes such a link, the link alone, before it
builds that box, and it never sends a line, reads a state or lists an inbox through one.

Claude Code keeps its sign-in in the login Keychain. The helper reads it outside the box and gives the session its
access token only, in the session's mode-600 env file, so no session in a box renews a sign-in or writes the Keychain.
In the box, Claude Code's own reads of the Keychain fail at once and its turn goes on with that token (a kernel test
runs the installed Claude Code in a box so). When the token lasts less than an hour more, or has run out, the helper
renews it first, outside every box and with no person: Claude Code's own renewal, under Claude Code's own lock, in one
print run whose model requests go to a stand-in of the helper on `127.0.0.1`, so no model runs. That run's own settings
win over an `env` map that a session wrote into `~/.claude.json`: no such map sends the refresh token through a proxy of
the session's, puts an API key in place of the sign-in, or puts a `PATH` of its own first (the run gets the helper's own
`PATH`, on which Claude Code finds the `security` that reads and writes the sign-in). A renewed token is given when it
lasts 5 more minutes. A renewal that fails stops the start with its reason, and the helper tries again later; a sign-in
whose refresh token has ended needs a person. A session that runs longer than its token stops at its next call; the hub
then starts a new attempt of its task, with no card for the owner, and that start renews the token.

A primary task of a Codex agent whose start policy is `app-server` runs Codex's thread with no sandbox of its own in
the box, because the box allows no second sandbox. Its box denies each write, hard link and new file on the whole
disk, and then allows these places only: its task's folder, its outputs in the checkout (`outputs/<task>`), Codex's
home (`~/.codex` and `CODEX_HOME`), the runner's record file (`~/.fleet/screen-<session>.jsonl`), the runner's own
control folder and log (`~/.fleet/runners/<agent>/<task>`, `~/.fleet/logs/<agent>/<task>.log*`), `TMPDIR`, `/tmp`,
`/private/var/folders`, `/dev`, and, as in every box, the paths of its own session id in Claude Code's `projects`
(`~/.claude/projects/*/<session id>.jsonl` and `<session id>/`, also in `CLAUDE_CONFIG_DIR`) and a new folder there. In
Codex's home it writes none of the files closed to every box above, none of the `skills`, `rules`, `prompts`,
`plugins`, `agents`, `memories` and `automations` folders, which a later Codex session or the Codex app loads, and none
of the `shell_snapshots` and `tmp` folders, which a running Codex session runs again (each of its commands first
sources its shell snapshot, and the `tmp/arg0-macos` folder of its start comes first on their `PATH`). Every other file
there stays writable: its sign-in, its logs, its databases and its new rollouts among them. A home in a temporary
folder stays closed. So it cannot write `~/.claude.json`, `~/Documents`, the rest of the checkout, `~/.local/bin`,
Homebrew's folders, `/Users/Shared`, `/Applications`, `/var/tmp` or a mounted volume. This is not the same as Codex's
`workspace-write`, which the owner approved for it:

- its commands reach the network, because Codex's own process and its commands share one box;
- commands can start a program outside every box through launchd, Launch Services or Apple Events, and can write the
  user's preferences. `workspace-write` refused these unless the requester said yes;
- a write outside its places fails at once with `EPERM`, where `workspace-write` asked the requester;
- it cannot write the rest of the checkout, which was `workspace-write`'s working folder, and it can write all of
  `/private/var/folders` (not only `TMPDIR`), all of `/dev` and Codex's home but its closed files and folders;
- Codex's own process has the same limits as its commands, so it installs no system skill and can sync no plugin
  there, keeps a requester's "always allow" only for the thread, and runs its commands with no shell snapshot and no
  folder of its own first on their `PATH`.

A screen task keeps the open box.

What the box does not stop: a session can still ask launchd, Launch Services or an app (by Apple Events) to start a
program, and, in every box but the confined one, it can still change files that a program outside the box runs or reads
later where no rule names them (the fleet checkout, `~/.claude.json`, a program in a folder of a `PATH` that is not the
helper's, the runtimes' instruction files such as `~/.claude/CLAUDE.md`, and in Codex's home the skills, rules, prompts,
plugins, agents, memories and automations, the shell snapshots of the agent's other Codex sessions, the owner chat's
among them, and their `tmp` folder, the helper's other files in `~/.fleet`). Of those, the confined box can change only
its outputs in the checkout; in Codex's home it can still change the files that it does not close, which a later Codex
session reads (its sign-in, its logs and its databases among them). macOS shows a process of the same user the arguments
and the environment of the agent's other processes, so a task session can read the variables of another window, its
session credential and its tokens among them, and it can write into and read the terminals of the other windows
(`/dev/ttys*`). The files that a runner removed when it started (its prompt, and an ACP runner's MCP file with its
credentials and its system file) stay in `~/.fleet/sessions` until the sweep, a minute after the window has ended. The
owner chat, the manager and the conversations do not run in a box. A box allows no second sandbox in it: on a Mac, a
task's start text gives the options that turn off the sandboxes of SwiftPM, swiftc and xcodebuild, and the screen runner
asks Codex for none.

## What an agent's read of a server shows, and what it does not

The agent that holds a server at Fix through the door can read that server's files with `ops <server> look`: a bash
script that the server runs in a box (`host/ops-root`, `look_box`), over a read-only `/dev/fuse` projection (`LookFuse`,
falling back to unit `InaccessiblePaths` only where `/dev/fuse` is not available) and output scrubber. No person
approves a look. The box is the boundary, so this section says what it stops and what it does not.

**What the box stops, for a script of any content.**

- **A write.** The whole file system is read-only for the script, the folders of the server's accounts and the
  server's own temporary folders included. The script has 64 MiB of memory for files of its own, which go when it
  ends.
- **The network.** The box has no network device, the calls that make or use a socket are refused, and so is
  io_uring. A script reaches no address, no local database and no Docker socket.
- **Other processes.** The script sees only its own processes: no other process's environment, command line or
  memory, no shared memory, no terminal of a person, and none of the kernel's own folders for root (its debug and
  tracing folders).
- **A hidden folder.** The key stores of a server (the accounts' password files, the SSH host keys, certificates'
  private keys, VPN and backup settings, the vault's and the door's own folders), the stores of databases and of
  containers, the folders of code libraries, and each folder that the server's own list names. A hidden folder is
  an empty folder for the script.
- **A folder that a look cannot search,** with all that is in it. A look makes its list of hidden files for each
  call, and a folder whose names it does not read to the end is hidden whole: a folder with more than 4,000
  folders or 250,000 entries right in it, a folder more than 48 levels down or with a path of more than 1,024
  characters, and a folder that the server could not read. A folder at least two levels down with more than 50
  names of secrets or of stores right in it is hidden whole too, and one with more than 12 such files of one
  ending (a folder of migrations or of certificates). When `/dev/fuse` projects the server's trees, individual
  hidden files inside those trees cost the unit no mount properties and do not collapse app trees at 600 paths; for
  paths outside `/dev/fuse` (or without `/dev/fuse`) with more than 600 paths that are there, the folders that hold
  the most of them are hidden whole, with no folder that the box itself runs from among them. And the list ends at
  1,000,000 entries read, at about
  100,000 paths held or after 20 seconds: then each folder that it did not reach is hidden whole, which is the
  level of the server's folders that the list was at and all below it, and that can be an app's own folders. The
  look's answer names the first ten of the folders that it hid whole, and says how many more there are. No look
  runs on a server whose top folder cannot be read or holds more than 250,000 entries, or whose non-projected paths
  to hide that are there are more than 600 with no folders of its apps that can be hidden whole in their place.
- **A hidden file, its canonical symlink target and its hard links:** a file that a systemd unit names as its
  settings or its credentials, a unit file written on the server that holds a value itself, a file with one of the
  usual names of a file with secrets (`.env`, a private key, a database's settings file of a common framework, and
  a password file such as `restic-password`; not the system's own rules for passwords in `/etc/pam.d` and
  `/var/lib/pam`, and not a file that only has the word in its name and has a usual ending of an app's code or
  pages, such as `.php` or `.ts`, or of a unit),
  the dot entries of each account's home, the canonical target (`look_realpath`) of any symlink with such a secret
  name, unit reference or home dot-entry, and any sibling hard link sharing `(st_dev, st_ino)` with a hidden secret
  file or fixed key file (`/etc/shadow`, `/etc/mysql/debian.cnf`). Each of them, and each fixed key folder, is
  hidden at its real path too, whichever folder above it is a link; in the folders that the system's packages fill or
  that the box runs from (most of `/usr`, `/etc/ssl/certs`), that holds for a home's dot entries only. A hidden file is
  an empty file for the script.
  With `/dev/fuse` active, lookup and open check names, canonical targets and inodes on each call (`entry_valid=0`),
  so an atomic rename during a look keeps the new file hidden too. A form of the door
  that puts a file in its place waits until no look runs. So does a form that runs the agent's own command or
  script, an account's tool or a package's tool, and no look starts while one of those runs, or while a program
  that one of them started still runs. The door's other forms run fixed commands of the system (a restart, a
  certificate's renewal, a log's rotation), which replace no file that a look hides by itself.
- **Credentials in readable settings and log files.** Read-time scrubbing in `LookFuse` and output scrubbing in
  `look_run` redact PEM private key blocks, connection-string passwords, bearer headers, common API and session
  tokens, and secret key-value assignments to `[REDACTED BY OPS-ROOT]`, while leaving shell, Python and JavaScript
  code expressions untouched.
- **Time, memory, processes and open files** have limits: 120 seconds, 512 MiB, 64 processes, 1,024 file descriptors.

Each server proves its box itself before the first look, and again after a new version of the host program, a
restart or a new systemd. One script in the box tries the main ways: a read of a file in a hidden folder, of hidden
files, of a secret symlink's plain-named target and of a secret file's plain-named hard link, read-time and output
`[REDACTED BY OPS-ROOT]` scrubbing, a write in seven places and in four other forms, a socket of five kinds, four of
the system calls
that the box refuses, the kernel's debug folder, and another process. A server whose box fails the test runs no look. The script
does not try each line above: `test_host_parts.LookBoxLive` tries the others (a unit's settings file, a home's dot
entries, Docker's folder, other processes' environments, the limits) on a real Ubuntu 24.04 and 26.04.

**What the box does not stop.**

- **A secret whose file name and value shape match no rule:** a custom secret with no known token prefix or secret
  assignment key in a file whose name is in no rule, or inside a binary archive. What the system's packages installed
  (`/usr` except `/usr/local`, `/usr/src` and `/usr/share/nginx`; `/boot`; `/snap`), and `/lost+found`, are not
  searched for names (though hard links to known secret inodes stay hidden). The agent that holds the server adds a
  path to the server's own list with `ops <server> hide <path>`.
- **A compiled copy of a hidden Python file in another place.** Beside a hidden `.py` file (or a hidden `.py`
  symlink), a look hides its folder's cache (`__pycache__`) and an old `.pyc` or `.pyo`. It does not find a cache
  folder that Python's own settings move elsewhere (`PYTHONPYCACHEPREFIX`), or a copy written there during the look.
- **A hidden file that another program renames during a look without `/dev/fuse`:** where `/dev/fuse` is active,
  `entry_valid=0` re-evaluates the new inode and keeps it hidden; only in an unprivileged container where `/dev/fuse`
  cannot mount can an unlocked mid-look `rename` replace an `InaccessiblePaths` bind mount until that look ends. A
  server without `/dev/fuse` has no check at lookup or open: a look there hides only what its list held at its start.
  The same is true everywhere for a folder that no projected folder holds.
- **Data that is no key:** logs with customers' data, uploaded files, a mail queue.
- **What a key is worth.** The agent's session has the network. A key that a look does read can be used from there:
  where an app's key is in a file that no rule hides, a look is worth that app's own rights.
- **A lock.** A script can hold a read lock on a file that it can read, for the time that it runs.
- **Text that steers.** A server's files hold what strangers wrote: a log line has a customer's address, name and
  words. The agent that reads them can be steered by them, and only its own judgement stops that. So `ops` says with
  each look's answer that it is data, the door records each look (the agent, its task, the server, the call's hash
  and the count of bytes that went back, never the script and never the bytes), and an agent that reads strangers'
  text all day and has its Shell box off holds no server.

A look runs only on a server that the door holds at `fix`, for the agent that holds it at Fix. The hub's own machine
and a machine of the fleet's agents hold the fleet's own keys, and a CI host that two businesses share holds the keys
of both: no look runs there. No look runs on a server that the manager's hold keeps at rule-only either, until the
manager ends the hold.

## What the holder of the fleet's own servers can do there

Each Linux server of a fleet, a server that runs agents or the hub's server, is a host of the door at `rule-only`.
One agent holds all of them: the fleet's DevOps agent, or, in a fleet with none, the manager when it runs alone on a
server that is not the hub's. This section says what that agent can do on such a server and what it cannot.

**What it can do.** Run the fixed root forms of `host/ops-root`: restart or reload a service, enable a unit, restart
the server, refresh the package lists (`apt-update`), run the security upgrades, upgrade Tailscale, empty the journal
and the package cache. Use `apt-update` only on a trusted host. When APT runs, the hooks that the administrator
configured in `/etc/apt/apt.conf.d/` run as root. Read why the
server failed or is slow with `ops <server> health`. Read the server's logs and its units with the fixed reads, as the
user `ops-agent`, which has no root. A restart or a reboot can end the work that runs on that server: the holder
answers for the time. On the door's own server it reads the versions, the updates that wait, the failed units, the
listeners and the disk (`ops door:self <read>`), which the door reads as its own user with no root; it reads no
file's content and no journal there.

**What it cannot do, whatever the door's file says.** Run a command, a script or a file install of its own, or the
wide read `look`: the server's own `ops-root` refuses each of them by its mode and by the mark of a machine of the
fleet, which only root on that server can take away. Compare or delete a file as root (`same`, `covers`, `drop`), or
have a key placed there. Restart, reload or enable `nftables.service`: such a server keeps its firewall in ufw, and
each start, reload or stop of that unit removes every firewall rule, ufw's too. No statement of the owner lifts this,
and no mode of the server does.

**What `health` and the fixed reads show.** `health` reads counters of `/proc` and of the memory groups, the name of
a process (the kernel's 15 characters), and the lines of the journal that the kernel, journald and systemd-oomd
wrote. It reads no process's arguments or environment and no file's content. A process chooses its own name and the
name of its group, so a line of `health` can hold up to 300 characters that an agent of that server wrote: it is
data, as every answer of a server is. The fixed read `status <unit>` prints
the arguments of that unit's processes, as `ps` shows them to every user of the server, and `journal` prints what the
journal holds: a key that a program writes into its arguments or its log is visible there.
`active` gives the current unit state. `enabled` gives the unit file state. `blame` gives the time each unit took
to start. `show` reads these properties one at a time, so their values can come from different times.
It accepts only `Id`, `LoadState`, `ActiveState`, `SubState`, `UnitFileState`, `Result`, `MainPID`, `NRestarts`,
`ActiveEnterTimestamp`, `ExecMainStartTimestamp`, `StateChangeTimestamp`, `FragmentPath`, `DropInPaths`,
`EnvironmentFiles` and `ExecStart`. The last two give only file paths and program paths or names, respectively.
`show` always refuses `Description`. Without `--description`, `systemd-run` can put the full command line there,
including secret arguments.

**What the hub decides, and what it does not.** The hub proposes the fleet's servers and the agent that holds them.
The owner's app takes a server only when its own Tailscale and the server itself say that it is one, and an agent
only when its own server says that it runs alone there. So a fault of the hub can make another agent that runs alone
on its server the holder, with the fixed forms above. It cannot add another device as a host, it cannot give more
than the fixed forms, and it cannot move to another address an entry of the door's file that holds a business's
servers, a database, a commit target or an account that a Mac session wrote.


## What the door's commit rules guard, and what they do not

The door decides each commit that goes through it, on a repository that the door's file names for an agent. It
refuses a change of the files that an agent's runtime reads as its instructions or settings (`AGENTS.md`,
`CLAUDE.md`, `.claude/**` and the like), of `.github/**`, and of a tailnet policy file, and since 25 November 2026 a
file at a folder's path, a file under a file, a delete of anything but a file, and a branch that moved while the door
decided (`door_targets.py`, `NEVER_PATHS`, `head_refused`).

These rules guard only the door's own commits. An agent that holds its own GitHub grant on a repository, a token at
write or deploy, pushes with that token, and the door does not see that push. On a repository that the door's rules
guard (each repository that an Operator holds through the door, and each GitOps repository), only the owner gives
such a grant. Where the owner gives one, for example to the fleet's Operator on its own repositories, the door's rules
there hold against every other agent, not against that one.
