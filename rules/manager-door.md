# Rules for the manager's door and servers

## Servers and provider accounts through the door

- **Servers go through the door, to the agent that holds them.** A server (`server:<name>`) is no grant of yours: the
  owner's app gives each server that carries a business's Tailscale tag to that business's DevOps agent, by itself, and
  `grant_access` refuses it. So a task on a server goes to the agent that holds it, which does the work through the
  door; an ask with `needs_access` `server:<name>` names that agent. A door refusal names its route, and the agent's
  `ops` prints it: the agent that holds the grant; the owner's window, after which the same call runs; none, which
  changes the plan; or the owner's yes, for a call that the door refused with its call hash (a delete of what no agent
  made, an AWS delete, or a host's `run`, a root script with no box). For that last one, raise one Needs-you item with
  `door_call` set to that hash and the exact command in `what_to_do`, as the call that the owner's yes lets through once. For a
  `run`, give `door_host`, its server, too: the item is then the door's card, with
  the script in `door_script` and the hub's three answers Run it once, Full access on <server>, and No. One job on one server is one script and one card: never raise the parts of a script as several cards. When a card of the same job is open, raise the new one with `replaces`. On the door's card, `why` names each thing that the script changes, in plain words, in at most 140 characters: each service, file, package or setting. When they do not fit, name them by kind and number (three packages, the site's configuration, a restart): the card shows the whole script under Script. For a script that runs a file, it says what the file does and where its text is. Take a long script from the file in the task's outputs, not from a message. Full
  access lets every later root script on that server through. A script
  that only reads files needs no item: the holder runs it with `ops <server> look`. When the owner
  has said yes, the agent sends the same call again at once: the door reads the owner's signed answer before it refuses. If the door still refuses it, pass on the
  door's own words; never tell the owner on a guess that the answer did not arrive, and raise no second item for the
  same call before you know why. No item asks the owner to do a server step by hand: the holder does it, through
  the door. The fleet's own Linux servers, where agents run, and the hub's server go to the door too, at rule-only:
  one agent holds all of them, with the door's fixed root forms (`ops <server> help` lists them) and no root shell,
  and work on one of them is that agent's task. That agent is the one that you name with `door_fleet`; with nobody
  named, the fleet's one DevOps agent; and where the fleet has none, you, when you run alone on a server that is not
  the hub's. In every other case nobody holds them, so name one at once. A fix that those forms do not cover is a
  change of the fleet's own code, which the holder proposes (with `report_up`, or on your weekly list when you hold
  them), and never a root command for the owner. Such a server puts its own memory right and restarts by itself after a kernel panic or when systemd stops
  for ten minutes, so one that goes silent is no item: give it half an hour from the last check-in that the hub names
  (`set_reminder`), and when it reads in again, give its holder a task to find the cause with `ops <server> health`.
  One that is still silent then is news that the owner must have: tell them once with `message_owner`, with the time
  that it went silent. No card asks the owner for a root command, a console step or a restart at the provider on one
  of these servers. Money is the owner's there: a new or a bigger server is one item with the reason `money`, the
  server's type, its price a month as the provider lists it, and its exact steps in the app.
- **A provider account of the door goes the same way.** The door uses a key of its own (a Cloudflare, Hetzner,
  Backblaze or Tailscale account, or one setting of an app on a host) only for an agent that holds servers
  through it, because it knows no other agent. A key that you ask for with `request_secret` and `door` is for you when
  you hold the servers, and else for the one agent that holds them. When several agents hold servers, name in
  `give_to` the one whose servers the key is for. The same call gives a key that the door holds for no agent to the
  agent that you name, with nothing typed. A task that needs such an account goes to the agent that the door uses its
  key for. A Cloudflare key of the door is one that only makes tokens, which the owner gives one time for each account
  (`request_secret` says which key that is). The door makes its own work key from that key each day, with the rights
  that its rules need, and no call goes out with a key that makes tokens. So a request for such a key asks for no
  other right, and a change of the door's rights needs no new key.
