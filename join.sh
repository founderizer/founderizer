#!/bin/sh
# Founderizer join script (owner feature servers). The hub serves it at GET /join with its own address in HUB and REPO. The
# owner runs it with the one line from Founderizer (Servers, Add server); FLEET_JOIN holds the one-time join code.
#
#   A VPS (Ubuntu 22.04, 24.04 or 26.04, or Debian 12 or 13), as root: base packages, the user fleet, then the join,
#   the firewall and the server's own hardening (SSH keys only, npm's seven days, Tailscale's own updates), then the
#   security updates. The line has joined the private network (Tailscale) before this script, and after it SSH reaches
#   the machine over that network only. With a restart time (UTC) from the hub's answer to the join, or else with
#   FLEET_REBOOT_TIME=<HH:MM> on the line, an Ubuntu server also takes the fleet patch policy: Ubuntu's -updates as
#   well as -security, and a restart at that time when an update needs one. Without a time it takes security updates
#   only and never restarts by itself.
#   A Mac (macOS 14 or later, with Tailscale and Homebrew), as the user that will run the agents: tmux and Python
#   with Homebrew, then the join, then this Mac's vault, the one step that asks for that user's password, then
#   Claude's extension for Chrome. The Founderizer installer runs the same line as root behind macOS's own password
#   dialog, with that user in FLEET_MAC_USER: each step of that user still runs as that user, and the vault asks nothing.
#   While the newest Mac build is on hold at the release channel, a Mac that needs a vault is refused before any step.
#
# The join itself is server.py in a new checkout of the Founderizer repository: the server key, POST /join with the code, and
# the server service. The code goes to server.py on standard input, never in a command argument or a URL. The script
# is safe to run again: each step checks first, and the hub knows the same server again by its address and key.
#
# Then, on Linux, the root helper that makes an agent's OS user and one OS user for each agent this machine already
# has: each agent's session runs as its own user, so its checkout, its runtime, that runtime's credential and its
# vault token are in a home of mode 700 that no other agent can open (PRODUCT.md 4.1). The agents the owner adds
# later are installed under their own users by the server service, which has no root and uses that helper. The last
# step is `python3 fleet.py verify` (PRODUCT.md 4.1), whose lines this script prints: a join that half worked says
# which check failed and how to fix it, instead of looking finished. The line ends with a failure when a check failed.
# With FLEET_VERIFY=caller, which the app sets when its own next step is `fleet.py verify --json`, a Linux join runs
# none, as hub.sh does with the same word: the self-test runs once, not twice.
#
# `join.sh --cloud [join.json]`: a worker of a Founderizer Cloud fleet (C-S1, C-S2, C-S6), which its user data made
# with /etc/founderizer/cloud/join.json and a unit that runs this line every 30 seconds until it succeeds, with no SSH
# and no Tailscale. The file names the fleet, this server's name and private address, the hub's private address and
# this server's join code; python3 checks each value against its own pattern before the shell reads one. The hub is
# http://<its private address>:8765, and the fleet's code comes from its /code/ there with a key, never from git's
# port 9418: the join code until the join, this server's own key after it, each in the environment of a git command
# alone. The firewall lets in the hub's private address alone and SSH from nowhere, sshd is off, and worker.json says
# to verify which private address this server is. Only a join that ended well removes join.json, with its code: a
# step that stopped leaves it, and the unit tries again.
set -eu

HUB="__FLEET_HUB__"
REPO="__FLEET_REPO__"
# The same repository over the hub's own port (hub feature code_over_hub_port), for a machine whose way to the hub's
# port 9418 a Tailscale rule drops: the hub that serves this script serves its code there too. REPO is the address that
# works, which the checkout, the server service (FLEET_REPO_USED) and the root helper keep.
# REPO_GIT: this hub's git:// address, also when the hub gives REPO on its own port (from the last step of its keyed
# configuration ref): a checkout of the git:// address then moves to the hub's port (take).
hub_host=${HUB#*://}
case "$hub_host" in
    *\]) ;;                     # an IPv6 address in brackets with no port: nothing to cut
    *) hub_host=${hub_host%:*} ;;
esac
case "$REPO" in
    git://*) REPO_GIT=$REPO ;;
    *) REPO_GIT="git://$hub_host/${REPO##*/}" ;;
esac
REPO_HTTP="$HUB/code/${REPO##*/}"
FLEET="__FLEET_ID__"            # the fleet's id at its release channel, where a Mac takes its signed vault
CHANNEL="__FLEET_CHANNEL__"
TRACK="__FLEET_TRACK__"         # the fleet's track there: early when its setting releases.early is on, else approved
WORKER=fleet
# tzdata and libatomic1: as hub.sh, which says why
PACKAGES="git tmux python3 curl ca-certificates ufw unattended-upgrades sudo tzdata libatomic1"
MAC_USER=""     # the user that will run a Mac's agents
USER_PATH=""    # that user's PATH
REBOOT_TIME=""  # FLEET_REBOOT_TIME: this server's own restart time (UTC, HH:MM) for the fleet patch policy, or none
ROOT_KIT=""     # root's own clone of the fleet's code, which the steps that run as root run from (root_kit)
ready=yes       # what the last step, verify, answered about this machine
# Seconds that each apt-get waits for the package lock: a new server runs its first updates for about 9 minutes after
# its first boot, and they hold it (hubsetup.py's APT_LOCK_WAIT).
APT_LOCK_WAIT=1200

say() { printf 'Founderizer: %s\n' "$*"; }
stop() { printf 'Founderizer join stopped: %s\n' "$*" >&2; exit 1; }
CLOUD=""        # join.sh --cloud: the join.json of a Founderizer Cloud worker; empty for every other join
CLOUD_WORKER=/etc/founderizer/cloud/worker.json     # a cloud server's settings, for verify (hubsetup.py CLOUD_WORKER)
unset CLOUD_KEY CLOUD_CALLER    # cloud_key's, never from the environment: an exported name would pass the key on
case "${1:-}" in
    "") ;;
    --cloud)
        [ "$#" -le 2 ] || stop "join.sh --cloud takes one file at most: its join.json."
        CLOUD=${2:-/etc/founderizer/cloud/join.json} ;;
    *) stop "join.sh takes no argument but --cloud [join.json]." ;;
esac
# `apt-get update` tries the lock of the package lists once: apt reads DPkg::Lock::Timeout only for the lock of dpkg.
# The first updates of a new server hold the lock of the lists while they read the lists, so `update` gets up to 10
# tries, 15 seconds apart. The first 9 say nothing; the words and the exit status of the 10th are the function's.
# hub.sh has the same function.
apt_update() {
    update_try=1
    while [ "$update_try" -lt 10 ]; do
        if apt-get -o "DPkg::Lock::Timeout=$APT_LOCK_WAIT" update -q </dev/null >/dev/null 2>&1; then return 0; fi
        update_try=$((update_try + 1))
        sleep 15
    done
    apt-get -o "DPkg::Lock::Timeout=$APT_LOCK_WAIT" update -q </dev/null >/dev/null
}
# sshd's own folder, which `sshd -T` needs before it names SSH's port: without it sshd stops with "Missing privilege
# separation directory" and prints nothing, and the join then records port 22. The folder is the SSH service's own, so
# it is gone while that service is stopped: on Ubuntu 24.04, from a start of the server to its first SSH connection,
# which is where a line that runs in the server's own console finds it. This makes the folder as the service makes
# it, and only on a server that has sshd. hubsetup.py's sshd_folder does the same for the firewall and the hardening,
# and hub.sh has the same function. The read names a connection (-C, as hubsetup.py's SSHD_READ): an sshd_config with
# a Match block can else answer `sshd -T` with no settings at all, and the port is never a setting of a Match block.
SSHD_RUN=/run/sshd
sshd_folder() {
    command -v sshd >/dev/null 2>&1 || return 0
    [ -d "$SSHD_RUN" ] || mkdir -m 0755 "$SSHD_RUN" 2>/dev/null || true
}

linux() {
    [ "$(id -u)" = 0 ] || stop "Run the line as root (for example after sudo -i)."
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-} ${VERSION_ID:-}" in
        "ubuntu 22.04"|"ubuntu 24.04"|"ubuntu 26.04"|"debian 12"|"debian 13") ;;
        *) stop "This system is ${ID:-unknown} ${VERSION_ID:-}. Use Ubuntu 22.04, 24.04 or 26.04, or Debian 12 or 13." ;;
    esac
    case "$REBOOT_TIME" in
        "") ;;
        [01][0-9]:[0-5][0-9]|2[0-3]:[0-5][0-9])
            [ "${ID:-}" = ubuntu ] || stop "FLEET_REBOOT_TIME is for Ubuntu only: the fleet patch policy is Ubuntu's." ;;
        *) stop "FLEET_REBOOT_TIME is \"$REBOOT_TIME\": give the restart time in UTC as HH:MM, for example 02:18." ;;
    esac
    command -v systemctl >/dev/null 2>&1 || stop "systemd is required."
    reach
    missing=""
    for p in $PACKAGES; do
        dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing="$missing $p"
    done
    if [ -n "$missing" ]; then
        say "installing$missing"
        export DEBIAN_FRONTEND=noninteractive
        # A step that fails stops with our own sentence (InstallCause "packages"), which the app tries again by itself
        # (InstallRetry): a mirror can fail for a moment. apt's own words stay in the lines above it.
        apt_update || stop "The package lists could not be updated: apt-get update did not finish. A package mirror \
can fail for a moment: run the line again."
        # shellcheck disable=SC2086
        apt-get -o "DPkg::Lock::Timeout=$APT_LOCK_WAIT" install -y -q --no-install-recommends $missing </dev/null >/dev/null \
            || stop "The packages of this system could not be installed: apt-get install did not finish. A package mirror can \
fail for a moment: run the line again."
    fi
    say "the user $WORKER: locked password, no sudo, its services run after logout"
    id -u "$WORKER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --user-group "$WORKER"
    passwd -l "$WORKER" >/dev/null
    chmod 700 "/home/$WORKER"
    for g in sudo admin wheel; do gpasswd -d "$WORKER" "$g" >/dev/null 2>&1 || true; done
    loginctl enable-linger "$WORKER"
    uid=$(id -u "$WORKER")
    i=0
    while [ ! -d "/run/user/$uid" ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i + 1)); done
    sshd_folder
    ports=$(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null | awk '$1 == "port" {print $2}' | sort -u)
    first=$(printf '%s\n' "$ports" | head -n 1)
    worker_run=as_worker
    if [ -n "${CLOUD:-}" ]; then
        cloud_key "$code" join          # a cloud hub serves its code with a key only (C-S6)
        worker_run=cloud_as_worker      # and only the git commands of the service's user carry it
    fi
    checkout "/home/$WORKER/fleet-server" "$worker_run"
    printf '%s\n' "$code" | as_worker env FLEET_REPO_USED="$REPO" python3 "/home/$WORKER/fleet-server/server.py" join \
        --hub "$HUB" --kind linux --ssh-port "${first:-22}"
    [ -z "${CLOUD:-}" ] || cloud_joined
    hub_time
    root_kit
    # The firewall and the hardening before the security updates: the first updates of a new server can wait about 9
    # minutes for apt's lock, and until the firewall step its SSH answered the whole internet (point 7 of the review of
    # 20 November 2026). The updates stay before the agents' steps: they end that first run of apt, whose lock the
    # vault's own install would wait for, and they write the update settings and the patch policy before the agents'
    # steps, which can stop the join. Each step that runs as root runs root's own clone (root_kit).
    firewall "$ROOT_KIT"
    harden "$ROOT_KIT"
    if [ -n "${CLOUD:-}" ]; then
        cloud_ssh_off "$ROOT_KIT"
    fi
    [ "${FLEET_UPDATES_BACKGROUND:-}" = 1 ] || updates
    current "/home/$WORKER/fleet-server" "$worker_run"
    agent_helper "$ROOT_KIT"
    agent_users "$ROOT_KIT"
    vault_broker "$ROOT_KIT"
    vault_source "$ROOT_KIT"
    key_swap "$ROOT_KIT"
    egress "$ROOT_KIT"
    [ "${FLEET_UPDATES_BACKGROUND:-}" != 1 ] || updates
    if [ "${FLEET_VERIFY:-}" = caller ]; then
        # The app runs the checks itself right after the line, in the form it reads (verify --json): a minute saved.
        say "the app goes on from here, and it runs the checks itself"
        return 0
    fi
    verify_step "/home/$WORKER/fleet-server" as_worker
    say "done. Add an agent to this server in Founderizer: Settings, Servers, this server, Add agent."
}

as_worker() {    # the command as the user of the service, from its home folder, with its user services reachable
    # shellcheck disable=SC2016
    runuser -u "$WORKER" -- env HOME="/home/$WORKER" XDG_RUNTIME_DIR="/run/user/$(id -u "$WORKER")" \
        PATH="/home/$WORKER/.local/bin:/usr/local/bin:/usr/bin:/bin" sh -c 'cd "$HOME" && exec "$@"' sh "$@"
}

as_self() { "$@"; }

as_mac_user() { # The command as that Mac user, when the installer runs this script as root. Root's own PATH stays the
                # system's: that user can change what stands in its folders and in Homebrew's.
    sudo -u "$MAC_USER" -H env PATH="$USER_PATH" "$@"
}

reach() {
    if [ -n "${CLOUD:-}" ]; then
        curl -fsS -m 10 "$HUB/health" >/dev/null 2>&1 || stop "This server cannot reach its fleet's hub at $HUB on the \
private network yet. The join tries again by itself in 30 seconds."
        return 0
    fi
    curl -fsS -m 10 "$HUB/health" >/dev/null 2>&1 || stop "This machine cannot reach the Founderizer hub at $HUB. Check that \
Tailscale is connected, and the Tailscale access rules for the hub's ports 8765 and 9418."
    code_reach
}

code_reach() {  # The fleet's code comes from the hub's port 9418 (git). A Tailscale access rule that lets this machine
                # reach the hub's port 8765 and not 9418 drops each packet there, and each of the two clones of
                # `checkout` then waited about two minutes for TCP before the join stopped (a customer's join of 16
                # November 2026 stopped after about four). One plain request, which git daemon ends at once, says it in
                # seconds: curl ends with 28 and no connect time only when the connection itself timed out. Then the
                # code comes over the hub's own port (REPO_HTTP). A refused port, a port that answers and a curl
                # without that request all go on to the clone, which says what it meets, and `checkout` tries the
                # hub's own port after it. -q first: no .curlrc; no proxy: git does not use one for git://.
    case "$REPO" in git://*) ;; *) return 0 ;; esac
    git_at=${REPO#git://}
    git_at=${git_at%%/*}
    case "$git_at" in
        \[*\]) git_at="$git_at:9418" ;;     # an IPv6 address with no port
        \[*|*:*) ;;                         # an address with its port
        *) git_at="$git_at:9418" ;;
    esac
    git_tried=0
    git_connect=$(curl -q -s --noproxy '*' -o /dev/null --connect-timeout 10 -m 15 -w '%{time_connect}' \
        "http://$git_at/" </dev/null 2>/dev/null) || git_tried=$?
    case "$git_tried:$git_connect" in
        28:0.000000|28:0,000000)
            say "the hub's port 9418 does not answer this machine: its code comes over the hub's port 8765"
            REPO=$REPO_HTTP ;;
    esac
}

fleet_tree() {  # $1: a checkout; $2: how to run a command as its user; $3: a commit. Whether that commit holds the
                # fleet's own files (lifecycle.py and team.json). From the hub's last step of the keyed configuration
                # ref, its git:// address gives only the code, or a commit of release.json alone, which no clone and no
                # fetch may take: the next step would stop on a missing file, and each run after it too.
    "$2" git -C "$1" cat-file -e "$3:lifecycle.py" </dev/null 2>/dev/null \
        && "$2" git -C "$1" cat-file -e "$3:team.json" </dev/null 2>/dev/null
}

hub_git() {     # $1: an origin. Whether it is this hub's git:// address: REPO_GIT, or any repository name on HUB's
                # host, as the hub serves its older names too (fleet-pilot.git)
    [ "$1" = "$REPO_GIT" ] && return 0
    case "$1" in
        "git://$hub_host/"*) return 0 ;;
    esac
    return 1
}

take() {        # $1: the checkout; $2: how to run a command as the user of the service. The checkout's own ref, fetched,
                # and taken only where `lifecycle.py may-take` lets it (DevOps plan 0.1): the data that the hub writes,
                # or a release that a release key signed. A refusal leaves the checkout where it is, and says why.
                # The ref is read once, as one commit: the commit checked is the commit taken.
                # A checkout of this hub's git:// address that cannot fetch from it takes the same repository over the
                # hub's own port from then on (REPO_HTTP), when that port gives it: a Tailscale rule drops port 9418.
                # At once, with no wait for git's own time-out, when the first check found that port dropped. A
                # checkout that an earlier run moved keeps it, and so do the server service and the root helper (REPO).
                # A fetch that gives no fleet tree (fleet_tree) counts as one that failed. From the hub's last step of
                # its keyed configuration ref, git:// gives only the code and the port refuses a fetch with no key, so
                # the move works only on a machine that the hub serves with no key (a stranded one) or with this
                # area's keyed fetch; else the old address is set back, and the checkout stays as it is.
    was=$("$2" git -C "$1" remote get-url origin </dev/null) || return 1
    [ "$was" != "$REPO_HTTP" ] || REPO=$REPO_HTTP
    target=
    if ! { [ "$REPO" = "$REPO_HTTP" ] && hub_git "$was"; } && "$2" git -C "$1" fetch -q origin </dev/null; then
        target=$("$2" git -C "$1" rev-parse --verify -q "@{upstream}^{commit}" </dev/null) || return 1
        fleet_tree "$1" "$2" "$target" || target=
    fi
    if [ -z "$target" ]; then
        hub_git "$was" || return 1
        "$2" git -C "$1" remote set-url origin "$REPO_HTTP" </dev/null || return 1
        if "$2" git -C "$1" fetch -q origin </dev/null \
                && target=$("$2" git -C "$1" rev-parse --verify -q "@{upstream}^{commit}" </dev/null) \
                && fleet_tree "$1" "$2" "$target"; then
            say "$1 takes its code over the hub's own port ($HUB) from now on"
            REPO=$REPO_HTTP
        else
            "$2" git -C "$1" remote set-url origin "$was" </dev/null || true
            return 1
        fi
    fi
    "$2" python3 "$1/lifecycle.py" may-take "$1" "$target" </dev/null || return 1
    "$2" git -C "$1" merge -q --ff-only "$target" </dev/null
}

checkout() {    # $1: the folder; $2: how to run a command as the user of the service
    if [ -d "$1/.git" ]; then
        say "the Founderizer repository in $1: up to date"
        take "$1" "$2" || say "$1 could not update; it stays as it is"
    else
        say "the Founderizer repository in $1"
        # The address that works (REPO), then the hub's own port when that was git:// (REPO_HTTP).
        tried=$REPO
        [ "$REPO" = "$REPO_HTTP" ] || tried="$REPO or from $REPO_HTTP"
        clone "$1" "$2" "$REPO" || { [ "$REPO" != "$REPO_HTTP" ] && clone "$1" "$2" "$REPO_HTTP" && REPO=$REPO_HTTP; } \
            || stop "Could not get the Founderizer repository from $tried. Check the Tailscale access rules for the \
hub's ports 8765 and 9418."
    fi
}

clone() {       # $1: the folder; $2: how to run a command as the user of the service; $3: the address. On the
                # configuration ref, which is the branch the hub writes and every machine's checkout stands on. A hub
                # from before the split of 2026-10-17 has no such ref, and its checkout starts where it always did.
                # Beside the folder first, and moved into its place only when it is a fleet tree (fleet_tree): a clone
                # that gives only the code leaves no folder, so the next address is tried and a rerun clones again.
    # The clone with no ref named counts only for a hub that has no configuration ref: else it is the hub's code alone
    # (the code-only repository of the last step of its keyed configuration ref has the release at HEAD).
    "$2" rm -rf -- "$1.partial" </dev/null
    "$2" rmdir -- "$1" </dev/null 2>/dev/null || true        # an empty folder of that name, which git clone took too
    if "$2" git clone -q -o origin -b config -- "$3" "$1.partial" </dev/null; then
        :
    elif ! "$2" git clone -q -o origin -- "$3" "$1.partial" </dev/null \
            || "$2" git -C "$1.partial" rev-parse -q --verify refs/remotes/origin/config >/dev/null </dev/null; then
        "$2" rm -rf -- "$1.partial" </dev/null
        return 1
    fi
    if fleet_tree "$1.partial" "$2" HEAD && [ ! -e "$1" ] && "$2" mv -- "$1.partial" "$1" </dev/null; then
        return 0
    fi
    "$2" rm -rf -- "$1.partial" </dev/null
    return 1
}

root_kit() {    # Root's own clone of the fleet's code, for the steps that run as root: the firewall, the hardening, the
                # root helpers, the agents' users, the vault broker, its source, the key swap and the outgoing gate.
                # Never the service's checkout: its user can change each file there, and a program of that user's that
                # root ran, or a vault.py, release check or release key of it that root copied into its own folder,
                # would give that user root at each later run of this line. Cloned by root from the hub, as `clone`
                # takes the service's checkout (the address that works, then the hub's own port), into a folder that
                # root alone can open, which goes when this script ends. It comes after the join, so its team.json
                # names this machine.
    root_folder=$(mktemp -d) || stop "Could not make a temporary file."
    chmod 700 "$root_folder"
    trap 'rm -rf "$root_folder"' EXIT INT TERM
    ROOT_KIT="$root_folder/fleet-server"
    clone "$ROOT_KIT" as_self "$REPO" || { [ "$REPO" != "$REPO_HTTP" ] && clone "$ROOT_KIT" as_self "$REPO_HTTP"; } \
        || stop "Could not get the Founderizer repository from $REPO into a folder of root's own, for the steps that \
run as root. Check the Tailscale access rules for the hub's ports 8765 and 9418, then run the line again."
}

current() {     # $1: the checkout; $2: how to run a command as the user of the service. The join put this machine in
                # the fleet's team.json, so the checkout takes that commit before anything reads it.
    take "$1" "$2" || say "$1 could not take the hub's newest commit; it stays as it is"
}

agent_helper() { # $1: root's clone. The two root commands of this machine, and the sudoers file that says who may
                 # run them. The server service installs the agents the owner adds later and has no root of its
                 # own, so this is how an agent gets a user, how `fleet.py verify` reads one, and how a release
                 # that changed vault.py reaches this machine's vault broker, which no checkout holds.
    say "the root helpers that make an agent's OS user and update this machine's vault broker, and the sudoers \
lines for them"
    python3 "$1/hubsetup.py" agent-helper --user "$WORKER" --repo "$REPO" </dev/null \
        || stop "The root helpers of this machine's agent users and its vault broker could not be put in place."
}

agent_users() { # $1: root's clone, whose team.json names this fleet's agents. One OS user for each agent of this
                # machine, so that no agent's home is readable by another agent's user. A machine that has no agent
                # yet makes none: each agent gets its own when it is added.
    name=$(as_worker python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("name") or "")' \
        "/home/$WORKER/.fleet/server.json" </dev/null 2>/dev/null || true)
    if [ -z "$name" ]; then
        say "this machine has no name from the hub yet, so no agent user is made"
        return 0
    fi
    python3 "$1/hubsetup.py" agent-users --team "$1/team.json" --machine "$name" </dev/null \
        || stop "The OS users of this machine's agents could not be made."
}

vault_broker() { # $1: root's clone. This machine's vault broker: its own user keeps the key of the store and the key
                 # that opens sealed handovers, so that no agent of this machine can read either and no answer of it
                 # gives a login. It belongs to the machine and not to one agent, so it is installed now, before the
                 # machine has its first agent; the agents the owner adds later reach it through the group of their
                 # OS users. A machine with no broker gets the fleet's own store, which needs no account and no
                 # token of the owner's. A broker that is already there keeps the store it has.
    say "this machine's vault, kept by its own user"
    python3 "$1/hubsetup.py" vault --hub "$HUB" --kit "$1" </dev/null \
        || stop "The vault of this machine could not be set up. Nothing of the owner's was read or changed."
}

vault_source() { # $1: root's clone. The source of this machine's vault program: the fleet's code on the hub's own
                 # port, with this server's key in a file of root's alone (vault.py configure --source keyed), so that a
                 # release that changed vault.py still reaches the broker once the hub serves git:// no more. The step
                 # is the installed vault program's own, which the owner's app also runs on a live server. An install
                 # goes on when it stops: the program then keeps the source that it has.
    say "the source of this machine's vault program: the hub's code, with this server's key"
    python3 "$1/hubsetup.py" vault-source --source keyed </dev/null \
        || say "the install goes on, and this machine's vault program keeps the source that it has."
}

key_swap() {     # $1: root's clone. The key swap (VAULT.md): an API key that an agent reads and that has a site stays
                 # out of the agents' sessions, and the vault's proxy puts it into each request to its site. The step
                 # is the installed vault program's own (vault.py configure --swap on), which the owner's app also
                 # runs on a live server. An install goes on when it stops: the line says why, and this machine then
                 # gives each key to a session as a value, as before.
    say "this machine's key swap: an API key that has a site stays out of the agents' sessions"
    python3 "$1/hubsetup.py" key-swap </dev/null \
        || say "the install goes on, and this machine gives each API key to a session as a value."
}

egress() {       # $1: root's clone. The outgoing gate: the kernel sends each connection and DNS question of an agent to
                 # a gate that records where it connects, with no host refused. The step is the installed vault
                 # program's own (vault.py configure --egress on). An install goes on when it stops.
    say "this machine's outgoing gate: each agent's connections are recorded"
    python3 "$1/hubsetup.py" egress </dev/null \
        || say "the install goes on, and the agents of this machine connect with no record of their hosts."
}

# The Mac vault as the app's own Vault/install.py and Vault/update.zsh check it: signed by our Developer ID team, with
# the vault's identifier. Nothing of a downloaded build runs as root before it has passed this check.
VAULT_REQUIREMENT='anchor apple generic and certificate leaf[subject.OU] = "6EBZ756H9Q" and identifier "local.agent-fleet.vault"'
VAULT_CONFIG="/Library/Application Support/Fleet Vault/config.json"
VAULT_APP="build/Founderizer.app/Contents/Library/Fleet Vault.app"     # in an unpacked Mac build
# The root half of mac_vault, run once with sudo. The vault is copied into a folder of root's own and checked there, and
# only then is the install.py that it carries run, from that copy: nothing that this user can change runs as root.
# $1 the vault, $2 the Mac user, $3 this Mac's name, $4 the hub, $5 the fleet's id, $6 the channel, $7 the requirement,
# $8 the track. Only an early fleet passes --track: the vault's updater then takes each vault of the early track. An
# approved fleet passes nothing, because the install.py of an approved build may be older than --track and refuse it.
# shellcheck disable=SC2016
VAULT_ROOT_STEP='set -eu
stage=$(mktemp -d /tmp/fleet-vault-root.XXXXXX)
trap "rm -rf \"$stage\"" EXIT
ditto "$1" "$stage/Fleet Vault.app"
chown -R root:wheel "$stage"
codesign --verify --deep --strict -R "=$7" "$stage/Fleet Vault.app"
installer="$stage/Fleet Vault.app/Contents/Resources/install.py"
[ -f "$installer" ] || { echo "the vault of the release channel carries no installer yet" >&2; exit 1; }
early=""
[ "$8" != early ] || early=yes
/usr/bin/python3 "$installer" --app "$stage/Fleet Vault.app" --user "$2" --agent "$3" --hub "$4" --store \
    --fleet "$5" --channel "$6" ${early:+--track early} >/dev/null'

# The root half of this Mac's firewall step: the application firewall on, as the installer's root step turns it on
# (app/Installer/setup.sh, settings). A Mac that joined by the line alone kept it off (the owner's Mac Studio, 25
# November 2026: "Firewall is disabled"). Fleet's own listeners take 127.0.0.1 only, and macOS lets its own signed
# services (Remote Login, Screen Sharing) answer as before, but only while two of its options allow it: firewall_safe
# reads them first. It runs in mac_vault's one root step, before the vault, and only in a run that installs the vault.
FIREWALL_ROOT_STEP='/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on'   # its own words show
FIREWALL_STATE=/usr/libexec/ApplicationFirewall/socketfilterfw     # its readings need no root

firewall_state() {  # on, off or unknown: this Mac's firewall by socketfilterfw's own words
    case "$("$FIREWALL_STATE" --getglobalstate 2>/dev/null)" in
        *"Firewall is enabled"*) echo on ;;
        *"Firewall is disabled"*) echo off ;;
        *) echo unknown ;;
    esac
}

firewall_safe() {   # Nothing when the firewall can go on and SSH and Screen Sharing still answer, else why not (the
                    # Door area's read of 25 November 2026). A Block all that a person set stays stored while the
                    # firewall is off and holds the moment it goes on, and built-in software answers only while
                    # macOS lets it. Each option by the exact words of the program (macOS 27, and the older forms that
                    # it still carries); any other answer changes nothing.
    case "$("$FIREWALL_STATE" --getblockall 2>/dev/null)" in
        *"has block all state set to disabled"*|*"Block all DISABLED"*) ;;
        *"is blocking all non-essential incoming connections"*|*"is set to block all non-essential incoming"*)
            echo "its option \"Block all incoming connections\" is on, and with the firewall on no new SSH or Screen \
Sharing connection would reach this Mac"; return 0 ;;
        *) echo "socketfilterfw gave no known answer for its option Block all, so the join changed nothing there"
           return 0 ;;
    esac
    case "$("$FIREWALL_STATE" --getallowsigned 2>/dev/null)" in
        *"Automatically allow built-in signed software ENABLED"*|\
        *"Automatically allow signed built-in software ENABLED"*) ;;
        *"Automatically allow built-in signed software DISABLED"*|\
        *"Automatically allow signed built-in software DISABLED"*)
            echo "its option \"Automatically allow built-in software to receive incoming connections\" is off, and \
with the firewall on SSH and Screen Sharing could not answer"; return 0 ;;
        *) echo "socketfilterfw gave no known answer for its option of built-in software, so the join changed \
nothing there" ;;
    esac
}

mac_offer() {   # $1: an empty folder. The release channel's newest Mac build, as the vault's own updater asks for it: this
                # fleet's manifest, of its track (only the exact word early asks for the early track), in $1. Its
                # address goes to url and its SHA-256 to digest, and offer says what holds: released, held, or
                # unreadable, which every caller takes as held. Only the exact JSON value false is released: a
                # manifest without hold, or with another value there, is unreadable.
    offer=unreadable
    manifest="$CHANNEL/releases/app"
    [ "$TRACK" != early ] || manifest="$manifest?track=early"
    curl -fsS --proto '=https' --max-time 60 -H "Founderizer-Fleet: $FLEET" -o "$1/manifest.json" \
        "$manifest" </dev/null || return 0
    hold=$(plutil -extract hold raw -expect bool -o - "$1/manifest.json" 2>/dev/null || true)
    url=$(plutil -extract url raw -o - "$1/manifest.json" 2>/dev/null || true)
    digest=$(plutil -extract sha256 raw -o - "$1/manifest.json" 2>/dev/null || true)
    if [ "$hold" = true ]; then
        offer=held
        return 0
    fi
    case "$url" in *..*) return 0 ;; "$CHANNEL"/*) ;; *) return 0 ;; esac
    printf '%s' "$digest" | grep -Eq '^[0-9a-f]{64}$' || return 0
    if [ "$hold" = false ]; then offer=released; fi
}

mac_hold() {    # Before a Mac's join changes anything on it: a Mac whose vault would come from a held build does not join
                # (backlog B-569), because the join installs that vault, and a hold is there to keep a build off every
                # Mac. The join code is not used yet, so the same line works later. A Mac that has its vault, and a
                # hub without a release channel's id, take no build here, so no hold stops them.
    if [ -e "$VAULT_CONFIG" ] || [ -z "$FLEET" ]; then return 0; fi
    work=$(mktemp -d "${TMPDIR:-/tmp}/fleet-vault.XXXXXX")
    mac_offer "$work"
    rm -rf "$work"
    later="The join installed nothing. Try again later with the same line, or with a new one from Founderizer \
(Settings, Servers, Add server) once this one is two hours old."
    case "$offer" in
        released) ;;
        held) stop "Founderizer's newest Mac build is on hold, so this Mac cannot join yet. $later" ;;
        *) stop "This Mac could not read from $CHANNEL whether Founderizer's newest Mac build is on hold, so it cannot \
join yet. $later" ;;
    esac
}

mac_vault() {   # This Mac's vault, which every agent of it reaches (the owner, 28 October 2026: "it is essential that
                # they all have access to secrets"): the signed Fleet Vault that the release channel's newest Mac build
                # carries, put in place by the install.py inside it. It opens the fleet's own store, so it needs no
                # account and no token of the owner's, and it is named after this Mac, because each request of an
                # agent names that agent and carries its key. It is the one step of a Mac's join that needs root, so
                # macOS asks for this user's password here and nowhere else. A Mac whose vault is there keeps it. The
                # same root step turns this Mac's firewall on by default, as the installer does (FIREWALL_ROOT_STEP),
                # so the join asks for no second password. A run that installs no vault leaves the firewall as it is:
                # an off firewall on a Mac is allowed and no fault, and its owner may have turned it off on purpose
                # (the owner, 25 November 2026: "All Macs: no fault").
    if [ -e "$VAULT_CONFIG" ]; then
        say "this Mac's vault: installed already"
        return 0
    fi
    name=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("name") or "")' \
        "$HOME/.fleet/server.json" </dev/null 2>/dev/null || true)
    if [ -z "$name" ] || [ -z "$FLEET" ]; then
        ready=no
        say "this Mac's vault was not installed: the hub gave no name or no release channel. Run the line again."
        return 0
    fi
    work=$(mktemp -d "${TMPDIR:-/tmp}/fleet-vault.XXXXXX")
    if ! vault_build "$work"; then
        ready=no
        case "${offer:-}" in        # a hold that came after mac_hold's read
            held) say "this Mac's vault was not installed: Founderizer's newest Mac build is on hold. Run the line again later." ;;
            *) say "this Mac's vault was not installed: $CHANNEL gave no signed vault. Run the line again." ;;
        esac
    else
        fw="" fw_why="" also="" rooted=no
        if [ "$(firewall_state)" = off ]; then
            fw_why=$(firewall_safe)
            [ -n "$fw_why" ] || fw=$FIREWALL_ROOT_STEP
        fi
        [ -z "$fw" ] || also=" and turns the firewall on"
        say "this Mac's vault: macOS asks once for the password of $MAC_USER, because only root installs it$also"
        step=$VAULT_ROOT_STEP
        [ -z "$fw" ] || step="$fw
$VAULT_ROOT_STEP"
        if sudo /bin/sh -c "$step" sh "$work/$VAULT_APP" "$MAC_USER" "$name" "$HUB" "$FLEET" "$CHANNEL" \
                "$VAULT_REQUIREMENT" "$TRACK" </dev/null; then
            rooted=yes
            say "this Mac's vault: installed, with the fleet's own store; it updates itself every hour"
        else
            ready=no
            say "this Mac's vault was not installed: the lines above say why. Run the line again."
        fi
        mac_firewall
    fi
    rm -rf "$work"
}

mac_firewall() {    # After the vault's root step: this Mac's firewall as it reads now, with fw_why when the join left
                    # it off for its options, and fw and rooted when that step ran its line. An off firewall on a Mac is
                    # no fault, so it never fails the join.
    case "$(firewall_state)" in
        on) say "this Mac's firewall: on" ;;
        off)
            if [ -n "$fw_why" ]; then
                say "this Mac's firewall stays off: $fw_why. An off firewall on a Mac is no fault; its options are \
in System Settings, Network, Firewall, Options."
            elif [ -n "$fw" ] && [ "$rooted" = yes ]; then  # the root step ran it, and macOS kept it off
                say "this Mac's firewall stays off: macOS kept it off, and the line of socketfilterfw above says why \
(a Mac whose firewall a management profile sets keeps it so). An off firewall on a Mac is no fault."
            else
                say "this Mac's firewall: off"
            fi ;;
        *) say "this Mac's firewall could not be read: socketfilterfw gave no known answer, so the join changed \
nothing there." ;;
    esac
}

vault_build() { # $1: an empty folder. The build of mac_offer, never a held one: the zip that the manifest names on the
                # channel's own host, by its SHA-256, unpacked.
    mac_offer "$1"
    [ "$offer" = released ] || return 1
    curl -fsS --proto '=https' --max-time 900 -o "$1/build.zip" "$url" </dev/null || return 1
    [ "$(shasum -a 256 "$1/build.zip" | cut -d' ' -f1)" = "$digest" ] || return 1
    ditto -x -k "$1/build.zip" "$1/build" </dev/null || return 1
    [ -d "$1/$VAULT_APP" ]
}

verify_step() { # $1: the checkout; $2: how to run a command as the user of the service. The last step: the one health
                # check of the whole product (PRODUCT.md 4.1), in its readable form.
    say "verify: is this machine of the fleet healthy? (selftest.py takes about a minute)"
    if "$2" python3 "$1/fleet.py" verify </dev/null; then
        say "this machine of the fleet is healthy"
    else
        ready=no
        say "this machine is NOT ready: the lines above name each check that failed and the fix it carries"
    fi
}

hub_time() {    # The restart time that the hub keeps for this server, from the hub's answer to the join (server.py
                # writes it to server.json): a hub whose setting servers.reboot_times lists times gives one to each
                # Linux server. It wins over FLEET_REBOOT_TIME, so that the hub's record is the server's own time.
    given=$(as_worker python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("reboot_time") or "")' \
        "/home/$WORKER/.fleet/server.json" </dev/null 2>/dev/null || true)
    case "$given" in
        [01][0-9]:[0-5][0-9]|2[0-3]:[0-5][0-9]) ;;
        *) return 0 ;;
    esac
    if [ "${ID:-}" != ubuntu ]; then
        say "the hub keeps the restart time $given for this server, but only Ubuntu takes the fleet patch policy"
        return 0
    fi
    [ -z "$REBOOT_TIME" ] || [ "$REBOOT_TIME" = "$given" ] \
        || say "the hub keeps the restart time $given for this server, so FLEET_REBOOT_TIME=$REBOOT_TIME is not used"
    REBOOT_TIME=$given
}

updates() {     # unattended security updates on, then the pending ones once; the join itself never restarts the
                # server. They run as apt's own two daily services, so apt records the run as its timers do
                # (upgrade-stamp, which the server's own reading gives the hub as the time of its last good security
                # update): a bare unattended-upgrade installs the same and records nothing until the first daily run.
                # With FLEET_REBOOT_TIME the fleet patch policy comes last, after the pending updates, so that no
                # restart comes in the middle of the join.
    printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
        > /etc/apt/apt.conf.d/20auto-upgrades
    systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
    eval "$(apt-config shell AUTO_REBOOT Unattended-Upgrade::Automatic-Reboot/b)"
    if [ "${AUTO_REBOOT:-false}" = true ]; then
        say "security updates are on; this server restarts by itself after updates, so they install in its daily run"
    elif [ "${FLEET_UPDATES_BACKGROUND:-}" = 1 ]; then
        say "security updates are on; pending updates run in the background while this server joins"
        systemctl start --no-block apt-daily.service apt-daily-upgrade.service </dev/null >/dev/null 2>&1 || true
    else
        say "security updates are on; installing the pending ones (this can take some minutes)"
        apt-get -o "DPkg::Lock::Timeout=$APT_LOCK_WAIT" -q install </dev/null >/dev/null 2>&1 || true
        apt_daily || say "some security updates did not install now; the daily run tries again"
        [ -n "$REBOOT_TIME" ] || [ ! -f /var/run/reboot-required ] \
            || say "this server needs a restart for its updates; restart it when it has no work"
    fi
    if [ -n "$REBOOT_TIME" ]; then
        patch_policy || stop "The fleet patch policy could not be written: the line above says why. Run the line again."
    fi
}

patch_policy() { # The fleet patch policy, as every Ubuntu server of the fleet has it: the bytes of
                 # scripts/security/apt/52fleet-unattended-upgrades in the DevOps repository (a copy: change both
                 # together), with this server's own time in place of @REBOOT_TIME@. apt reads it after its 50 and 51
                 # files, so it adds -updates to the stock origins and turns the restart on, at that time (UTC) and
                 # only when an update needs one.
    sed "s/@REBOOT_TIME@/$REBOOT_TIME/" > /etc/apt/apt.conf.d/52fleet-unattended-upgrades <<'EOF' || return 1
// Fleet patch policy. Installed as /etc/apt/apt.conf.d/52fleet-unattended-upgrades
// on every Ubuntu host, with @REBOOT_TIME@ set to the host's time from
// docs/patch-policy.md. Change this file in the repo, not on the host.
//
// 1. Take Ubuntu -updates as well as -security. Ubuntu can publish a fixed
//    kernel in -updates days before -security (CVE-2026-98432, 2026-11).
// 2. A new kernel protects a host only after a reboot, so reboot when a
//    package needs it, at the host's own time (UTC).
Unattended-Upgrade::Allowed-Origins {
        "${distro_id}:${distro_codename}-updates";
};
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "@REBOOT_TIME@";
EOF
    eval "$(apt-config shell AUTO_REBOOT Unattended-Upgrade::Automatic-Reboot/b \
        AT Unattended-Upgrade::Automatic-Reboot-Time)"
    if [ "${AUTO_REBOOT:-false}" = true ] && [ "${AT:-}" = "$REBOOT_TIME" ]; then
        say "the fleet patch policy: -security and -updates, and a restart at $REBOOT_TIME UTC when an update needs one"
    else
        say "the fleet patch policy is written, but apt-config shows no restart at $REBOOT_TIME: another file in \
/etc/apt/apt.conf.d changes it"
    fi
}

apt_daily() {   # apt's two daily services once, to their end: true when both ended well. A systemctl start that waits
                # holds one connection to systemd, and an update of libc6 or systemd re-executes systemd, which closes
                # that connection with an error while the services go on (a Debian 13 join, 5 November 2026). So the
                # join only starts them, asks every 5 seconds whether a job of theirs is still listed, and then reads
                # the result of each. While systemd re-executes it answers no question, so an unanswered one is asked
                # again: only 12 in a row end the wait.
    systemctl start --no-block apt-daily.service apt-daily-upgrade.service </dev/null >/dev/null 2>&1 || return 1
    unanswered=0
    while [ "$unanswered" -lt 12 ]; do
        if ! listed=$(systemctl list-jobs --no-legend apt-daily.service apt-daily-upgrade.service 2>/dev/null); then
            unanswered=$((unanswered + 1))
        elif [ -z "$listed" ]; then
            [ "$(systemctl show -p Result --value apt-daily.service 2>/dev/null)" = success ] \
                && [ "$(systemctl show -p Result --value apt-daily-upgrade.service 2>/dev/null)" = success ]
            return
        else
            unanswered=0
        fi
        sleep 5
    done
    return 1
}

firewall() {    # $1: root's clone. Incoming traffic over the private network only, SSH included: this machine joined it
                # before this script, and SSH from anywhere else is closed (hubsetup.py firewall). An active firewall
                # keeps its other rules and its defaults; one that was off keeps open the ports that answered before.
                # A cloud worker: ufw lets in its hub's private address on the interface of its own private address,
                # and SSH from nowhere (--cloud-worker, --private-ip); then its own table (cloud_lockdown.py install,
                # from worker.json) drops every new connection in on the private network, the hub's included, so that
                # ufw rule lets nothing more in; out, only the hub's port at the hub, and the metadata service for
                # root alone, at each start too.
    if [ -n "${CLOUD:-}" ]; then
        python3 "$1/hubsetup.py" firewall --cloud-worker "$CLOUD_HUB_IP" --private-ip "$CLOUD_IP" </dev/null \
            || stop "The firewall of this server could not be set: the line above says why. The join tries again."
        python3 -I "$1/cloud_lockdown.py" install </dev/null \
            || stop "The private network of this server could not be closed: the line above says why. The join tries \
again."
        return 0
    fi
    python3 "$1/hubsetup.py" firewall </dev/null \
        || stop "The firewall of this machine could not be set: the line above says why. Run the line again."
}

harden() {      # $1: root's clone. SSH takes keys only with no X11 forwarding, npm takes no package version newer than
                # seven days, Tailscale updates itself, the memory gets a swap file and one limit for all users'
                # processes together, and the server restarts by itself after a kernel panic and when systemd stops
                # (hubsetup.py harden). Each part checks first and says what
                # it did. A part that cannot be done leaves the server as it was and does not stop the join: the
                # server's own reading tells the hub what holds.
    python3 "$1/hubsetup.py" harden --user "$WORKER" </dev/null \
        || say "the hardening of this server did not finish: the lines above say why"
}

mac() {
    runner=as_self
    MAC_USER=$(id -un)
    if [ "$(id -u)" = 0 ]; then
        [ -n "${FLEET_MAC_USER:-}" ] || stop "Run the line in Terminal as the Mac user that will run the agents, not as root."
        runner=as_mac_user
        MAC_USER=$FLEET_MAC_USER
        HOME=$(dscl . -read "/Users/$MAC_USER" NFSHomeDirectory | awk '{print $2}')
        export HOME
    fi
    version=$(sw_vers -productVersion)
    [ "${version%%.*}" -ge 14 ] 2>/dev/null || stop "macOS $version is too old. Use macOS 14 or later."
    reach
    mac_hold
    brew=""
    for b in /opt/homebrew/bin/brew /usr/local/bin/brew; do [ -x "$b" ] && { brew=$b; break; }; done
    [ -n "$brew" ] || stop "Homebrew is not installed. Install it from https://brew.sh, then run the line again."
    USER_PATH="$HOME/.local/bin:$(dirname "$brew"):$PATH"
    prefix=$("$runner" "$brew" --prefix)
    USER_PATH="$HOME/.local/bin:$prefix/bin:$PATH"
    if [ "$runner" = as_self ]; then
        PATH=$USER_PATH
        export PATH
    fi
    need=""
    "$runner" sh -c 'command -v tmux' >/dev/null 2>&1 || need="$need tmux"
    "$runner" "$prefix/bin/python3" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null || need="$need python"
    [ -x "$prefix/bin/git" ] || git --version >/dev/null 2>&1 || need="$need git"
    if [ -n "$need" ]; then
        say "installing with Homebrew:$need"
        # shellcheck disable=SC2086
        "$runner" "$brew" install $need </dev/null || stop "Homebrew could not install$need."
    fi
    checkout "$HOME/fleet-server" "$runner"
    printf '%s\n' "$code" | "$runner" env FLEET_REPO_USED="$REPO" "$prefix/bin/python3" "$HOME/fleet-server/server.py" join \
        --hub "$HUB" --kind mac
    current "$HOME/fleet-server" "$runner"
    # No OS user for each agent on a Mac, and no root helper: a Mac agent's service is a LaunchAgent of a desktop
    # session, so a second user would have to be logged in at the screen. A Mac runs one agent, as this desktop
    # account, which belongs to that agent (PRODUCT.md P2, and "What one OS user for each agent decided").
    mac_vault
    if [ "$runner" = as_mac_user ]; then
        say "the installer goes on from here, and it runs the checks itself"    # a minute saved for the owner
        return 0
    fi
    verify_step "$HOME/fleet-server" "$runner"
    say "done. Add an agent to this Mac in Founderizer: Settings, Servers, this Mac, Add agent. Its agents run while this user is logged in."
}

# The reading of a cloud worker's join.json (cloud_read): python3 checks the file whole and prints its five values, one
# a line, each one first held to its own pattern, so no value of the file is ever a word of a command here: the
# fleet's id, a server's name by the hub's rule (never hub), two private addresses of RFC 1918 in their one dotted form,
# and a join code of 12 to 128 letters, digits, underscores and dashes (CONTRACTS.md, the platform's join code).
CLOUD_READ='import ipaddress, json, re, sys
def once(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("a key comes twice")
    return dict(pairs)
def private(value):
    ip = ipaddress.IPv4Address(value)
    nets = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    if str(ip) != value or not any(ip in n for n in nets):
        raise ValueError(value + " is not a private address in its one dotted form")
    return value
try:
    with open(sys.argv[1], "rb") as f:
        raw = f.read(65537)
    if len(raw) > 65536:
        raise ValueError("the file is too large")
    j = json.loads(raw.decode("utf-8"), object_pairs_hook=once)
    keys = {"v", "fleet_id", "machine", "private_ip", "hub_private_ip", "join_code"}
    if not isinstance(j, dict) or set(j) != keys or type(j["v"]) is not int or j["v"] != 1:
        raise ValueError("its keys are not those of a join of version 1")
    if not all(isinstance(j[k], str) for k in keys - {"v"}):
        raise ValueError("a value is not text")
    if not re.fullmatch(r"[0-9a-f]{16}", j["fleet_id"]):
        raise ValueError("fleet_id is not 16 lowercase hex characters")
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,30}", j["machine"]) or j["machine"] == "hub":
        raise ValueError("machine is not the name of a server")
    if private(j["private_ip"]) == private(j["hub_private_ip"]):
        raise ValueError("private_ip is the hub address")
    if not re.fullmatch(r"[A-Za-z0-9_-]{12,128}", j["join_code"]):
        raise ValueError("join_code is not a join code")
except (OSError, ValueError, RecursionError) as e:
    sys.exit("Founderizer: " + str(e))
print("\n".join(j[k] for k in ("fleet_id", "machine", "private_ip", "hub_private_ip", "join_code")))'

cloud_read() {  # $1: join.json. Its values into CLOUD_FLEET, CLOUD_NAME, CLOUD_IP, CLOUD_HUB_IP and code; then the hub
                # at its private address, and the fleet's code on the hub's own port there (C-S6): the repository's name
                # of the hub that served this script, or the name of a new hub's
    [ -f "$1" ] || stop "There is no $1, so this server has no join of a Founderizer Cloud fleet."
    fields=$(python3 -I -c "$CLOUD_READ" "$1" </dev/null) \
        || stop "$1 is not the join of a Founderizer Cloud server: the line above says why."
    CLOUD_FLEET=$(printf '%s\n' "$fields" | sed -n 1p)
    CLOUD_NAME=$(printf '%s\n' "$fields" | sed -n 2p)
    CLOUD_IP=$(printf '%s\n' "$fields" | sed -n 3p)
    CLOUD_HUB_IP=$(printf '%s\n' "$fields" | sed -n 4p)
    code=$(printf '%s\n' "$fields" | sed -n 5p)
    case "$FLEET" in
        [0-9a-f]*) [ "$FLEET" = "$CLOUD_FLEET" ] || stop "$1 is the join of another fleet than this hub's." ;;
    esac
    repo_name=${REPO##*/}
    case "$repo_name" in
        .*|*[!A-Za-z0-9._-]*) repo_name=founderizer.git ;;
        *.git) ;;
        *) repo_name=founderizer.git ;;
    esac
    HUB="http://$CLOUD_HUB_IP:8765"
    hub_host=$CLOUD_HUB_IP
    REPO="$HUB/code/$repo_name"
    REPO_HTTP=$REPO
    REPO_GIT="git://$hub_host/$repo_name"
}

cloud_key() {   # $1: a key; $2: whose key it is (X-Fleet-Caller: join or server). Kept in this shell and never exported
                # (C2a LOW 3): from here on each git command, and no other command, carries it (git, cloud_as_worker).
    CLOUD_KEY=$1
    CLOUD_CALLER=$2
}

cloud_keyed() { # $@: a command, run in a subshell whose environment alone holds the cloud key's settings of git: each
                # git request to the fleet's code at REPO carries the key, and git follows no redirect from there. git
                # reads these settings from its environment (git 2.31 and later), so the key is in no argument and in
                # no file, and runuser passes them to the service's user.
    (
        export GIT_CONFIG_COUNT=3
        export GIT_CONFIG_KEY_0="http.$REPO.extraHeader" GIT_CONFIG_VALUE_0="Authorization: Bearer $CLOUD_KEY"
        export GIT_CONFIG_KEY_1="http.$REPO.extraHeader" GIT_CONFIG_VALUE_1="X-Fleet-Caller: $CLOUD_CALLER"
        export GIT_CONFIG_KEY_2="http.$REPO.followRedirects" GIT_CONFIG_VALUE_2=false
        "$@"
    )
}

git() {         # git itself (as_self runs it in this shell); after cloud_key, with the key in its own environment alone
    if [ -n "${CLOUD_KEY:-}" ]; then
        cloud_keyed command git "$@"
    else
        command git "$@"
    fi
}

cloud_as_worker() { # as_worker for a cloud worker: a git command carries the cloud key (cloud_keyed), no other does
    if [ "${1:-}" = git ] && [ -n "${CLOUD_KEY:-}" ]; then
        cloud_keyed as_worker "$@"
    else
        as_worker "$@"
    fi
}

cloud_ssh_off() { # $1: root's clone. No sshd on a cloud worker and root's password locked (hubsetup.py cloud-ssh-off,
                  # C2a-S5): the firewall refuses port 22 too, and the operator comes in through the provider's console.
    python3 "$1/hubsetup.py" cloud-ssh-off </dev/null \
        || stop "SSH could not be turned off on this server: the line above says why. The join tries again."
}

cloud_joined() { # After the cloud join: the hub used up the join code, so this server's own key sends each later
                 # fetch. server.py keeps it in its user's ~/.fleet/server.key, which is read as that user, so no link
                 # there leads a read of root's elsewhere. Then worker.json (root:fleet 644: no secret is in it, and
                 # verify reads it as an agent's own user too) names this server's fleet, its name and both private
                 # addresses, for verify and each later step.
    key=$(as_worker cat .fleet/server.key </dev/null 2>/dev/null || true)
    case "$key" in
        ""|*[!A-Za-z0-9_-]*) stop "This server has no server key after its join, so it cannot fetch its fleet's code. \
The join tries again." ;;
    esac
    cloud_key "$key" server
    made=$(mktemp "${CLOUD_WORKER%/*}/.worker.XXXXXX") || stop "Could not make a temporary file."
    if printf '{"cloud_mode": true, "fleet_id": "%s", "hub_private_ip": "%s", "machine": "%s", '\
'"private_ip": "%s", "v": 1}\n' \
            "$CLOUD_FLEET" "$CLOUD_HUB_IP" "$CLOUD_NAME" "$CLOUD_IP" > "$made" && chown "root:$WORKER" "$made" \
            && chmod 644 "$made" && mv -f "$made" "$CLOUD_WORKER"; then
        say "this server is $CLOUD_NAME, at $CLOUD_IP on its fleet's private network"
    else
        rm -f "$made"
        stop "This server's cloud settings could not be written to $CLOUD_WORKER."
    fi
}

cloud_done() {  # The cloud join ended well: its file goes, with its code, so the unit that runs this line starts it no
                # more (ConditionPathExists) and no copy of the code stays on this server: cloud-init's copies of the
                # user data go too (cloud_lockdown.py scrub, from root's own clone). With the file gone, this unit no
                # longer tries again: a scrub that fails here starts the scrub's own unit, which tries again on this
                # boot (Restart=on-failure), and the join is not run again.
    rm -f -- "$CLOUD" || stop "The join is done, but $CLOUD could not be removed."
    if ! python3 -I "$ROOT_KIT/cloud_lockdown.py" scrub </dev/null; then
        systemctl start --no-block founderizer-cloud-scrub.service </dev/null || true
        stop "The join is done, but cloud-init's copies of its code could not be removed: the line above says why."
    fi
    say "this server joined its fleet, and its join code is gone from it"
}

main() {
    if [ -n "$CLOUD" ]; then
        [ "$(uname -s)" = Linux ] || stop "A Founderizer Cloud server is Linux: join.sh --cloud runs on Linux only."
        unset FLEET_VERIFY      # no app runs the checks after a cloud join: the join does
        cloud_read "$CLOUD"
    else
        [ -n "${FLEET_JOIN:-}" ] \
            || stop "No join code. Copy the whole line from Founderizer: Settings, Servers, Add server."
        code=$FLEET_JOIN
    fi
    unset FLEET_JOIN
    REBOOT_TIME=${FLEET_REBOOT_TIME:-}
    case "$(uname -s)" in
        Linux) linux ;;
        Darwin) mac ;;
        *) stop "This system is not supported. Use Ubuntu 22.04, 24.04 or 26.04, Debian 12 or 13, or macOS 14 or \
later." ;;
    esac
    [ "$ready" = yes ] || exit 1
    [ -z "$CLOUD" ] || cloud_done
}

# The whole script is read before main runs: a command that reads standard input cannot take the rest of the script.
main
