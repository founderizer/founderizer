#!/bin/sh
# Founderizer hub installer. One line turns a fresh server into a working Founderizer hub: the one the Mac app and the iPhone app
# connect to, and the one every worker and joined server then fetches its code from.
#
#   A VPS (Ubuntu 22.04, 24.04 or 26.04, or Debian 12 or 13), as root, from a copy of the Founderizer repository on
#   that server:
#
#       sh hub.sh                           the install
#       sh hub.sh --source <git url>        clone the Founderizer repository first, then install from that clone
#       sh hub.sh --check                   say what it would do, change nothing
#       sh hub.sh --reclaim                 a hub that has an owner gets a new one: the owner's Mac is lost, or it
#                                           has a new address (HUB-INSTALL.md, "Run it again, update, remove")
#       sh hub.sh --manager-name NAME       the manager's own name in a new fleet; without it the name is manager
#       sh hub.sh --cloud                   a Founderizer Cloud hub, from the first boot's unit (see below)
#
# Its steps: base packages, the user fleet with lingering, the private network (Tailscale), the firewall, the bare
# repository and the hub's checkout on the configuration ref, the first team.json with the owner's own Mac proved by
# a one-time code, the root helper that makes an agent's OS user, one OS user for each agent of this machine,
# the fleet-hub, fleet-git and fleet-channels user services, each agent of this machine under its own OS user (its checkout,
# its runtime and its service), the end checks, this fleet's own id, security updates, this server's own hardening
# (SSH keys only, npm's seven days, Tailscale's own updates), the TCP window of a kept connection, and verify.
#
# With FLEET_MANAGER_SERVER=later, which Founderizer 0.1.112 and later set when they start it, it makes the fleet
# and no agent: no agent runs on the hub's server, because an agent has a shell and the central vault on this server
# holds every key. The first team.json gives the manager no server yet ("placed": false), and its own setup page in
# the app gives it one, then its AI provider and its sign-in; each agent installs only its own AI, on its own server.
# So the two agent steps find no agent there. Without it the manager runs beside the hub, as it always did: an app
# from before has no page that gives the manager a server, and this script is the newest release, which reaches a
# new hub before the app that the download page gives does.
#
# With FLEET_HUB_SERVER=shared the owner chose one server for all (a layout that the owner approved on 14 November
# 2026): the manager runs on this server, and the owner can add each later agent on this server too, each under its
# own OS user. The first team.json says so ("hub": {"shared": true}), and two more steps give this server what a
# joined server gets from its join: its own vault broker, so that an agent there can use a login or a key that the
# owner gives it, and its own server service, which installs those agents as a joined server's service does. It is a
# word of a hub's first install, and it does not go with FLEET_MANAGER_SERVER=later. Without the word no new agent
# goes onto the hub's server, as before. Such a fleet has no door on this server (HUB-INSTALL.md, "One server for
# all"). Founderizer gives the word since version 0.1.249, when the owner chooses "1 server" for a new fleet.
#
# With FLEET_OWNER_ACCESS='ssh-ed25519 <key> [comment]', the public line of an Ed25519 key that the owner holds (a key
# of their own, or the fleet's owner access key, whose private half a copy of an older Founderizer holds as
# owner-access.key; no copy holds it since VAULT.md's limit 33), root's authorized_keys gets that line in step 15: a hub
# that moves to a new server, which the owner's Mac did not make, can then be reached as root with that key
# (HUB-INSTALL.md, "A hub that moves to a new server").
#
# With FLEET_SHAPE_STEP=one, two or each, the first team.json keeps the step of the fleet's servers that the owner
# chose on the slider in Founderizer ("shape": {"step"}), so that both apps read one value. FLEET_SHAPE_STEP=one is
# FLEET_HUB_SERVER=shared, and that word alone keeps the step one. It is a word of a hub's first install: for a hub
# that runs, the owner's own command changes the step (POST /ui/servers/shape), and `hubsetup.py one-server` is the
# root part of one server for all there.
#
# With --cloud, the first boot's unit of a Founderizer Cloud hub runs this line as root, from root's own clone
# (/usr/local/lib/founderizer-kit, which the provisioner cloned at the signed release), on a new server whose user data
# put /etc/founderizer/cloud/first-boot.json there, and again after a stop until it ends with 0. A cloud hub has no
# Tailscale, no SSH, no git service, no claim and no agent: its root steps are hubsetup.py's cloud-first-boot (the
# owner's signed statement, the firewall of the private network and of the gate on 443, no sshd, the Hub CA and the
# certificates, hub.json, the central vault and the gate) in the place of the private network and the firewall; its
# first team.json names the owner by certificate (hubsetup.py cloud-team); only fleet-hub and fleet-channels run; and
# once the hub answers on its socket, the second run of cloud-first-boot tells the platform, with the Hub CA and the
# owner's certificate. It takes none of --reclaim (the operator's cloud-reclaim is the cloud's), --hostname, another
# --port, --source (root's steps run from root's own clone alone), FLEET_HUB_SERVER=shared and FLEET_OWNER_ACCESS,
# and it runs no verify: the platform's callback is its end.
#
# With FLEET_VERIFY=caller, which the app sets when its own next step is `fleet.py verify`, the last step here runs
# no verify: the app's step answers for this machine, and the self-test, about a minute, runs one time and not two.
# Without it this script ends with verify, as it always did, so an agent or a person that ran this line knows.
#
# Each agent's session runs as its own user, `fleet-<agent>`, so its checkout, its runtime, that runtime's
# credential and its vault token are in a home of mode 700 that no other agent of this machine can open
# (PRODUCT.md 4.1).
#
# The last step is `python3 fleet.py verify` (PRODUCT.md 4.1), whose lines this installer prints: an install that
# half worked says which check failed and how to fix it, instead of looking finished. The line ends with a failure
# when a check failed, so the agent or the app that ran it knows.
#
# The Tailscale auth key comes on standard input, never in an argument or a URL: it goes to a file that only root can
# read, and `tailscale up --auth-key=file:<path>` reads it from there. The claim code is made on this machine and
# never leaves it as text; the owner's Mac sends it back, and the address of that call becomes addresses.owner.
#
# It is safe to run again: every step checks first, nothing is destroyed, and a second run on a working hub changes
# nothing. A step that failed can be repeated by running the line again.
#
# IT TOUCHES NO MODEL PROVIDER CREDENTIAL. It installs the runtime of an agent of this machine and signs in to
# nothing: it never signs in to a provider, never writes, copies or refreshes a provider token, and makes no vault
# entry. It never touches that login.
# The owner signs in to their own account afterwards, from the app (UI-API.md, "Sign a machine in"): the app gives
# them the provider's own link, they authenticate in their own browser, and the code they get back is typed into the
# sign-in running on this server, which is where the provider's client writes the credential. That is the condition on
# which Anthropic permits an operator to host the unmodified binary, and it is what makes this install lawful to sell.
set -eu

HUB_USER=fleet
HUB_PORT=8765
# Root's own clone of the code, which the root steps of the owner's app run from (hubsetup.py ROOT_KIT, the same
# path: test_hub_install holds the two equal).
ROOT_KIT=/usr/local/lib/founderizer-kit
# The pause of a second claim (ports.py PAUSE, the same path: test_ports holds the two equal). Root holds the lock of
# this file, which only root can open, for the time of a claim with --reclaim (first_team).
PAUSE_MARK=/run/founderizer-hub-pause
# One run of this line at a time on a server (install_lock): two at once took apt's lock, the same clones, team.json,
# the services and the firewall each in turn, and each said what the other did. A file in /run that only root can
# open; the lock goes with the process that holds it, in every case, also with a kill.
INSTALL_LOCK=/run/founderizer-hub-install.lock
# The mark of a hub that this install makes: a file in root's own folder, which only root can write. The step of the
# hub's user writes it when it makes that user itself, with a new home folder, and the step of the repository takes
# it away, before this script runs anything as that user. While it is there, this script has run nothing as the
# hub's user, and that user has no file of its own that could run: its home came from the system's own skeleton.
# (Its lingering starts that user's systemd manager, which then has only the units that root installed.) A run that
# stopped before the step of the repository leaves the mark for the next run. That is right while nothing but this
# script ran as the hub's user between the two runs: an older copy of this script, or a command by hand, is what
# the mark cannot know.
NEW_HUB_MARK=/root/.founderizer-new-hub
# tzdata: the hub reads time zones, also UTC (hub.goal_settings), and a small image of Ubuntu has no zone data.
# libatomic1: the fleet's pinned Node (fleet.py NODE_VERSION), which installs and runs the npm programs of MCP servers,
# loads libatomic.so.1, and the image of Ubuntu 24.04 does not have it.
PACKAGES="git tmux python3 curl ca-certificates ufw unattended-upgrades sudo tzdata libatomic1"
# A cloud hub's packages besides those: openssl, which makes the Hub CA and every certificate of the fleet (hubsetup.py
# cloud_openssl), and which a minimal image of Ubuntu 24.04 can lack.
CLOUD_PACKAGES="openssl"
# The Founderizer files this installer needs in the copy it runs from. The rules, the manager's parts of them and its
# profile are in the list because the manager reads them at every start: a hub without them runs but has no manager
# worth the name.
NEEDED="hub/__init__.py fleet.py hubsetup.py ports.py releases.py selftest.py config-ref.sh team.json RULES.md rules/lead.md rules/manager.md profiles/manager.md"
# Seconds that each apt-get waits for the package lock: a new server runs its first updates for about 9 minutes after
# its first boot, and they hold it (hubsetup.py's APT_LOCK_WAIT).
APT_LOCK_WAIT=1200
# Seconds that `tailscale up` waits for the private network with the owner's key. With no limit it waits for ever on a
# tailnet that approves each new machine by hand, and the install waits with it (as the Mac app's
# InstallPlan.tailscaleUpWait).
TAILSCALE_UP_WAIT=300

check=no
source=""
port=$HUB_PORT
timezone=""
runtime=claude
claim_wait=1800
reclaim=no
manager_name=""         # the manager's own name in a new fleet, which its owner chose; none: manager
hostname=""             # its name in Tailscale, which is its name in Fleet: the name its provider gave it
root=""                 # --check only: a folder that stands in for / so the plan can be read on any machine
cloud=no                # --cloud: a Founderizer Cloud hub (see the top of this file)
cloud_fleet=""          # a cloud hub's fleet id and name, from hub.json (cloud_prepare)
cloud_name=""
step=0
ready=yes               # what the last step, verify, answered about this machine

say() { printf 'Founderizer: %s\n' "$*"; }
stop() { printf 'Founderizer install stopped: %s\n' "$*" >&2; exit 1; }
heading() { step=$((step + 1)); printf '\nFounderizer step %d: %s\n' "$step" "$*"; }
act() {                 # one changing command: in check mode it is only named
    if [ "$check" = yes ]; then
        printf 'Founderizer:   would run: %s\n' "$*"
    else
        "$@"
    fi
}
plan() { [ "$check" = yes ] && printf 'Founderizer:   would %s\n' "$*" || true; }
# `apt-get update` tries the lock of the package lists once: apt reads DPkg::Lock::Timeout only for the lock of dpkg.
# The first updates of a new server hold the lock of the lists while they read the lists, so `update` gets up to 10
# tries, 15 seconds apart. The first 9 say nothing; the words and the exit status of the 10th are the function's.
# join.sh has the same function.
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
# separation directory" and prints nothing, and the install then records port 22. The folder is the SSH service's
# own, so it is gone while that service is stopped: on Ubuntu 24.04, from a start of the server to its first SSH
# connection, which is where a line that runs in the server's own console finds it. This makes the folder as the
# service makes it, and only on a server that has sshd. hubsetup.py's sshd_folder does the same for the firewall and
# the hardening, and join.sh has the same function. The read names a connection (-C, as hubsetup.py's SSHD_READ): an
# sshd_config with a Match block can else answer `sshd -T` with no settings at all, and the port is never a setting of
# a Match block, so the connection changes no port that it names.
SSHD_RUN=/run/sshd
sshd_folder() {
    command -v sshd >/dev/null 2>&1 || return 0
    [ -d "$SSHD_RUN" ] || mkdir -m 0755 "$SSHD_RUN" 2>/dev/null || true
}

usage() {
    printf '%s\n' "Usage: sh hub.sh [--check] [--source <git url or path>] [--port N] [--timezone Z]" \
        "              [--runtime claude|codex] [--hostname NAME] [--claim-wait SECONDS] [--reclaim]" \
        "              [--manager-name NAME] [--cloud]"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --check) check=yes; shift ;;
        --source) source=${2:?--source needs a git url or a path}; shift 2 ;;
        --port) port=${2:?--port needs a number}; shift 2 ;;
        --timezone) timezone=${2:?--timezone needs a time zone}; shift 2 ;;
        --runtime) runtime=${2:?--runtime needs claude or codex}; shift 2 ;;
        --hostname) hostname=${2:?--hostname needs a name}; shift 2 ;;
        --claim-wait) claim_wait=${2:?--claim-wait needs seconds}; shift 2 ;;
        --reclaim) reclaim=yes; shift ;;
        --manager-name) manager_name=${2:?--manager-name needs a name}; shift 2 ;;
        --cloud) cloud=yes; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; stop "unknown option $1" ;;
    esac
done
case "$port" in ''|*[!0-9]*) stop "--port must be a number" ;; esac
case "$claim_wait" in ''|*[!0-9]*) stop "--claim-wait must be seconds" ;; esac
case "$runtime" in claude|codex) ;; *) stop "--runtime must be claude or codex" ;; esac
# The manager's name, by the hub's own rule for an agent's name (hub.py AGENT_NAME), and at most 26 characters: its OS
# user is fleet-<name>, and a user name has at most 32. It is none of the names that the fleet uses itself on a
# server (hubsetup.py FLEET_OWN_NAMES and FLEET_OWN_STARTS). It is checked here, before the first step, because the
# hub lets nobody rename a manager that has a server. hubsetup.py's manager_name has the same rule.
if [ -n "$manager_name" ]; then
    name_rule="--manager-name must be a name of 2 to 26 characters a-z 0-9 -, which starts with a letter and is none \
of the names that the fleet uses itself (owner, hub, agents, channels, chats, checks, git, pilot, server, vault, \
watch, work, and each name that starts with login- or vault-)"
    case "$manager_name" in
        owner|hub|agents|channels|chats|checks|git|pilot|server|vault|watch|work|login-*|vault-*) stop "$name_rule" ;;
        [!a-z]*|*[!a-z0-9-]*) stop "$name_rule" ;;
    esac
    if [ "${#manager_name}" -lt 2 ] || [ "${#manager_name}" -gt 26 ]; then stop "$name_rule"; fi
fi
manager_later=no        # the app gives the manager a server of its own (see the top of this file)
if [ "${FLEET_MANAGER_SERVER:-}" = later ]; then manager_later=yes; fi
hub_shared=no           # the owner chose one server for all: this server takes agents (see the top of this file)
if [ "${FLEET_HUB_SERVER:-}" = shared ]; then hub_shared=yes; fi
# The step of the fleet's servers that the owner chose in the first run (the slider "Your fleet's servers"), which the
# first team.json keeps (hubsetup.py shape_step): one, two or each. One server for all is the step one, so each of
# the two words gives the other, and the two must agree. It is checked here, before the first step.
shape_step=${FLEET_SHAPE_STEP:-}
case "$shape_step" in
    ""|two|each) ;;
    one) hub_shared=yes ;;
    *) stop "FLEET_SHAPE_STEP is \"$shape_step\": the step of the fleet's servers is one, two or each" ;;
esac
if [ "$hub_shared" = yes ]; then
    case "$shape_step" in
        ""|one) shape_step=one ;;
        *) stop "FLEET_HUB_SERVER=shared is the step one of the fleet's servers, so it does not go with \
FLEET_SHAPE_STEP=$shape_step" ;;
    esac
fi
# A cloud hub (see the top): the words that it does not take stop the line here, before the first step. Its manager has
# no server yet, as with FLEET_MANAGER_SERVER=later: no agent runs on the server that holds the central vault.
if [ "$cloud" = yes ]; then
    [ "$reclaim" = no ] || stop "--cloud does not go with --reclaim: a cloud hub's owner is the certificate of the \
owner's device, and its operator gives it a new one with hubsetup.py cloud-reclaim"
    [ -z "$hostname" ] || stop "--cloud does not go with --hostname: a cloud hub has no Tailscale, and its name is the \
platform's"
    [ "$port" = "$HUB_PORT" ] || stop "--cloud takes the hub's own port $HUB_PORT: the cloud firewall lets in that \
port alone from the fleet's private network"
    [ "$hub_shared" = no ] || stop "--cloud does not go with FLEET_HUB_SERVER=shared or FLEET_SHAPE_STEP=one: no agent \
runs on a cloud hub's server, which holds the central vault"
    [ -z "${FLEET_OWNER_ACCESS:-}" ] || stop "--cloud does not go with FLEET_OWNER_ACCESS: a cloud server has no SSH"
    [ -z "$source" ] || stop "--cloud does not go with --source: a cloud hub's root steps run only from root's own \
clone, which the provisioner cloned at the signed release, and never from a clone of another address"
    manager_later=yes
fi
if [ "$hub_shared" = yes ] && [ "$manager_later" = yes ]; then
    stop "FLEET_HUB_SERVER=shared puts the manager on this server, so it does not go with FLEET_MANAGER_SERVER=later"
fi
# The public line of FLEET_OWNER_ACCESS (see the top): one Ed25519 public key, in OpenSSH's own form, and
# nothing else. It is checked here, before the first step, so a wrong line stops the install before it changes anything.
owner_access=${FLEET_OWNER_ACCESS:-}
if [ -n "$owner_access" ]; then
    access_rule="FLEET_OWNER_ACCESS is not the public line of one Ed25519 key: it is 'ssh-ed25519', then the key's 68 \
characters, then one plain comment (letters, digits and @ . _ + : -, at most 100) or nothing, as 'ssh-keygen -y \
-f <key file>' prints it. A \
private key never goes in this word: if one went in, clear it from this shell's history (history -c) and from the \
command line that you copied"
    set -f      # the line is split into its words on purpose, and a * in it stays a *
    # shellcheck disable=SC2086
    set -- $owner_access
    set +f
    { [ "$#" -eq 2 ] || [ "$#" -eq 3 ]; } || stop "$access_rule"
    [ "$1" = ssh-ed25519 ] && [ "${#2}" -eq 68 ] || stop "$access_rule"
    case "$2" in
        AAAAC3NzaC1lZDI1NTE5AAAAI*[!A-Za-z0-9+/]*) stop "$access_rule" ;;
        AAAAC3NzaC1lZDI1NTE5AAAAI[A-P]*) owner_access="ssh-ed25519 $2" ;;       # 32 bytes: the 26th has no more
        *) stop "$access_rule" ;;
    esac
    # The line keeps its own comment, which says whose key it is (the fleet's access key, or the Mac's own key).
    if [ "$#" -eq 3 ]; then
        case "$3" in
            *[!A-Za-z0-9@._+:-]*) stop "$access_rule" ;;
        esac
        [ "${#3}" -le 100 ] || stop "$access_rule"
        owner_access="$owner_access $3"
    fi
    set --
fi
caller_verifies=no      # the app that started this install runs verify itself as its next step (see the top)
if [ "${FLEET_VERIFY:-}" = caller ]; then caller_verifies=yes; fi
if [ "$check" = yes ]; then
    root=${FLEET_CHECK_ROOT:-}
    say "check only: nothing on this machine changes."
fi

home="$root/home/$HUB_USER"
# The one name of the hub's repository and of its checkout: founderizer on a new hub. A hub made before this name
# has fleet-pilot, and a second run of this installer there keeps that name, so nothing of that fleet moves.
# Nothing else holds the name: the hub gives it to its machines (hub.py served_repository).
repo_name=founderizer
if [ ! -e "$home/$repo_name.git" ] && [ -d "$home/fleet-pilot.git" ]; then repo_name=fleet-pilot; fi
bare="$home/$repo_name.git"
kit="$home/$repo_name"
tree=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

as_user() {     # the command as the user of the services, from its home folder, with its user services reachable.
                # It gets no descriptor of the install's lock (8>&-), so nothing that it leaves running keeps the lock.
    if [ "$check" = yes ]; then
        printf 'Founderizer:   would run as %s: %s\n' "$HUB_USER" "$*"
        return 0
    fi
    # shellcheck disable=SC2016
    runuser -u "$HUB_USER" -- env HOME="$home" XDG_RUNTIME_DIR="/run/user/$(id -u "$HUB_USER")" \
        PATH="$home/.local/bin:/usr/local/bin:/usr/bin:/bin" sh -c 'cd "$HOME" && exec "$@"' sh "$@" 8>&-
}

fleet_tree() {  # $1: a checkout; $2: a commit; the rest: how to run a command as its user. Whether that commit holds
                # the fleet's own files (lifecycle.py and team.json): from the hub's last step of the keyed
                # configuration ref, its git:// address gives only the code, which no clone and no fetch may take.
    tree_at=$1
    tree_commit=$2
    shift 2
    "$@" git -C "$tree_at" cat-file -e "$tree_commit:lifecycle.py" </dev/null 2>/dev/null \
        && "$@" git -C "$tree_at" cat-file -e "$tree_commit:team.json" </dev/null 2>/dev/null
}

fleet_clone() { # $1: the address; $2: the folder; the rest: how to run a command as its user. A clone on the
                # configuration ref beside the folder, moved into its place only when it is a fleet tree (fleet_tree),
                # so that a clone that gives only the code leaves no folder that each later run would stop on.
    clone_from=$1
    clone_into=$2
    shift 2
    # .hub-clone, not .partial: the server service makes an agent's checkout beside it as .partial (server.py)
    "$@" rm -rf -- "$clone_into.hub-clone" </dev/null
    "$@" rmdir -- "$clone_into" </dev/null 2>/dev/null || true    # an empty folder of that name, which git clone took
    if "$@" git clone -q -o origin -b config -- "$clone_from" "$clone_into.hub-clone" </dev/null \
            && fleet_tree "$clone_into.hub-clone" HEAD "$@" && [ ! -e "$clone_into" ] \
            && "$@" mv -- "$clone_into.hub-clone" "$clone_into" </dev/null; then
        return 0
    fi
    "$@" rm -rf -- "$clone_into.hub-clone" </dev/null
    return 1
}

take() {        # $1: a checkout; the rest: how to run a command as its user. The checkout's own ref, fetched, and taken
                # only where `lifecycle.py may-take` lets it (DevOps plan 0.1): the data that the hub writes, or a
                # release that a release key signed. A refusal leaves the checkout where it is, and says why.
    taking=$1
    shift
    "$@" git -C "$taking" fetch -q origin </dev/null || return 1
    # the ref read once, as one commit: the commit checked is the commit taken
    target=$("$@" git -C "$taking" rev-parse --verify -q "@{upstream}^{commit}" </dev/null) || return 1
    fleet_tree "$taking" "$target" "$@" || return 1            # git:// that gives only the code: nothing is taken
    "$@" python3 "$taking/lifecycle.py" may-take "$taking" "$target" </dev/null || return 1
    "$@" git -C "$taking" merge -q --ff-only "$target" </dev/null
}

as_agent() {    # $1: an agent's own OS user; the rest: the command, as that user, from that user's own home, with no
                # descriptor of the install's lock (as_user)
    agent_as=$1
    shift
    if [ "$check" = yes ]; then
        printf 'Founderizer:   would run as %s: %s\n' "$agent_as" "$*"
        return 0
    fi
    # shellcheck disable=SC2016
    runuser -u "$agent_as" -- env HOME="/home/$agent_as" XDG_RUNTIME_DIR="/run/user/$(id -u "$agent_as")" \
        PATH="/usr/local/bin:/usr/bin:/bin" sh -c 'cd "$HOME" && exec "$@"' sh "$@" 8>&-
}

# ---------------------------------------------------------------- the steps

install_lock() {    # before the first step: this run holds the lock of INSTALL_LOCK until it ends (descriptor 8), and
                    # a second run while it holds it stops at once, with words that say so. A plan takes no lock, and
                    # a run that is not root leaves the words to preflight. Where flock is not there, or the file
                    # cannot be made, nothing is held and the install goes on, as before the lock.
    [ "$check" = no ] || return 0
    [ "$(id -u)" = 0 ] || return 0
    command -v flock >/dev/null 2>&1 || return 0
    (umask 077 && : >> "$INSTALL_LOCK") 2>/dev/null || return 0
    exec 8>>"$INSTALL_LOCK"
    # a second claim (--reclaim) is a run of this line too, and takes the same lock
    flock -n 8 || stop "another install or another second claim runs on this server now: let it end, then run the \
line again."
}

preflight() {
    heading "this server and this copy of Founderizer"
    if [ "$(id -u)" != 0 ]; then
        [ "$check" = yes ] || stop "Run the line as root (for example after sudo -i)."
        say "  this run is not root; the install itself needs root"
    fi
    if [ -r "$root/etc/os-release" ]; then
        # shellcheck disable=SC1090,SC1091
        . "$root/etc/os-release"
        case "${ID:-} ${VERSION_ID:-}" in
            "ubuntu 22.04"|"ubuntu 24.04"|"ubuntu 26.04"|"debian 12"|"debian 13")
                say "  ${PRETTY_NAME:-$ID $VERSION_ID}" ;;
            *) [ "$check" = yes ] || stop "This system is ${ID:-unknown} ${VERSION_ID:-}. Use Ubuntu 22.04, 24.04 or \
26.04, or Debian 12 or 13."
               say "  this system is ${ID:-unknown} ${VERSION_ID:-}; the install needs Ubuntu 22.04, 24.04 or \
26.04, or Debian 12 or 13" ;;
        esac
    else
        [ "$check" = yes ] || stop "This system has no /etc/os-release. Use Ubuntu 22.04, 24.04 or 26.04, or Debian 12 \
or 13."
        say "  no $root/etc/os-release here; the install needs Ubuntu 22.04, 24.04 or 26.04, or Debian 12 or 13"
    fi
    if ! command -v systemctl >/dev/null 2>&1; then
        [ "$check" = yes ] || stop "systemd is required: the hub runs as a systemd user service."
        say "  no systemd here; the hub runs as a systemd user service"
    fi
    # The clone and the check of the copy's commit both need git, which a minimal server does not carry: without
    # it a copy of the repository was refused as "not a git checkout" (the installer test of 22 October 2026). Its
    # HTTPS needs ca-certificates, which is only a recommended package of git: without it the check of the releases
    # (releases_reach) and a clone over HTTPS fail with "server certificate verification failed".
    if ! command -v git >/dev/null 2>&1; then
        if [ "$check" = yes ]; then
            plan "install git and ca-certificates, which the clone, the check of this copy's commit and the check of \
the releases need"
        else
            say "  installing git"
            export DEBIAN_FRONTEND=noninteractive
            apt_update || stop "The package lists could not be updated: apt-get update did not finish. A package mirror \
can fail for a moment: run the line again."
            apt-get -o "DPkg::Lock::Timeout=$APT_LOCK_WAIT" install -y -q --no-install-recommends git ca-certificates \
                </dev/null >/dev/null \
                || stop "The packages of this system could not be installed: apt-get install did not finish. A package mirror can \
fail for a moment: run the line again."
        fi
    fi
    if [ -n "$source" ]; then
        plan "clone the Founderizer repository from $source, then install from that clone"
        if [ "$check" = yes ]; then
            # The clone is not made in check mode, so there is no copy yet to measure, and no releases.py to read.
            plan "check that the clone carries $NEEDED, and a commit"
            plan "check that this server reaches the address that the hub takes its releases from, over HTTPS"
            plan "set each link that systemd-networkd marks failed up again (networkctl reconfigure), if this server \
cannot reach the releases and has no IPv4 route"
            return 0
        fi
        fresh="/root/fleet-kit"
        if git -C "$fresh" rev-parse --git-dir >/dev/null 2>&1; then
            say "  the Founderizer repository is in $fresh already"
        else
            [ ! -e "$fresh" ] || stop "$fresh is there and is not a Founderizer checkout. Move it away, or run the \
line from a copy of the repository without --source."
            say "  cloning the Founderizer repository into $fresh"
            git clone -q -- "$source" "$fresh" || stop "Could not clone the Founderizer repository from $source."
        fi
        tree=$fresh
    fi
    missing=""
    for f in $NEEDED; do [ -f "$tree/$f" ] || missing="$missing $f"; done
    [ -z "$missing" ] || stop "$tree is not a copy of the Founderizer repository: it has no$missing. Copy the repository to \
this server, or pass --source with its address."
    if [ "$check" = yes ] && ! command -v git >/dev/null 2>&1; then
        plan "check that $tree is a git checkout with a commit, once git is installed"
    else
        git -C "$tree" rev-parse HEAD >/dev/null 2>&1 || stop "$tree is not a git checkout with a commit. The hub's own \
repository is made from this one, so it must carry its history: copy a git checkout, or pass --source with its address."
    fi
    say "  Founderizer is in $tree"
    releases_reach
}

releases_reach() {  # The hub takes each release from its upstream (hub.py release_upstream: releases.DEFAULT_UPSTREAM,
                    # read from this copy, on a hub that sets no other) over HTTPS, so a server that cannot reach it
                    # installs and then takes no release. This check is in each run of this line: the app's,
                    # install_hub's, the install prompt's and a run by hand on a copy. One `git ls-remote`, the
                    # protocol of the hub's own fetch, which changes nothing, with no settings of root's own (the hub
                    # fetches as its own user), no password prompt and at most a minute; git's last line stays above
                    # the stop. github.com answers over IPv4 only. A server can have its IPv4 address at the provider
                    # and lose it on the machine: the owner's test hub did, on 16 November 2026, after systemd-networkd
                    # failed a DHCPv4 renewal, marked eth0 failed and did not try again (the lane record
                    # lanes/install-reaches-releases.md).
                    # So when git fails and there is no IPv4 route, the line sets each link that networkd marks failed
                    # up again (relink), waits up to 60 seconds for the route, and asks git again when the route is
                    # back. Its stop asks for a restart, and for an address only when the provider gives none, so that
                    # nobody is sent to buy an address that the server has. A hub that is there already (a second run,
                    # --reclaim) goes on, with a line that says so: a stop there keeps nothing from happening, and the
                    # owner's reclaim of a lost Mac needs no GitHub.
    releases=$(sed -n 's/^DEFAULT_UPSTREAM = "\([^"]*\)".*/\1/p' "$tree/releases.py" 2>/dev/null)
    [ -n "$releases" ] || stop "$tree/releases.py gives no address of the releases. Copy the repository again."
    host=${releases#*://}
    host=${host%%/*}
    if [ "$check" = yes ]; then
        plan "check that this server reaches $host over HTTPS, where the hub takes its releases"
        [ "$host" != github.com ] || plan "set each link that systemd-networkd marks failed up again (networkctl \
reconfigure), if this server cannot reach the releases and has no IPv4 route"
        return 0
    fi
    limit=""
    if command -v timeout >/dev/null 2>&1; then limit="timeout 60"; fi
    if releases_answer; then
        say "  this server reaches $host, where the hub takes its releases"
        return 0
    fi
    # github.com answers over IPv4 only, so a server with no default IPv4 route cannot reach it.
    ipv4=yes
    relinked=""
    if [ "$host" = github.com ] && ! ipv4_route; then
        ipv4=no
        failed=$(failed_links)
        if [ -n "$failed" ] && relink "$failed"; then
            ipv4=yes
            if releases_answer; then
                say "  this server reaches $host now, where the hub takes its releases"
                return 0
            fi
        fi
    fi
    if [ -e "$bare" ]; then
        # The install goes on, and a --reclaim waits for its claim: so the restart comes when the line has ended.
        if [ "$ipv4" = no ] && [ -n "$relinked" ]; then
            say "  this server lost its IPv4 route, which GitHub needs: its network service failed on $relinked, and \
this line could not bring the route back; when this line has ended, restart the server; if it still has no IPv4 \
route then, make sure that your provider gives it a public IPv4 address"
        elif [ "$ipv4" = no ]; then
            say "  this server has no IPv4 route, and GitHub answers over IPv4 only: when this line has ended, restart \
the server if your provider gives it an IPv4 address; if your provider gives none, add a public IPv4 address there"
        fi
        say "  the hub is there already, so the install goes on; the hub takes no release until git on this server \
can use $host"
        return 0
    fi
    if [ "$ipv4" = no ] && [ -n "$relinked" ]; then
        stop "This server lost its IPv4 route, which GitHub needs: its network service failed on $relinked, and this \
line could not bring the route back. Restart the server, then run the line again. If it still has no IPv4 route, make \
sure that your provider gives it a public IPv4 address."
    fi
    [ "$ipv4" = yes ] || stop "This server has no IPv4 route, and GitHub, where the hub takes its releases, answers \
over IPv4 only. If your provider gives this server an IPv4 address, restart the server. If it gives none, add a public \
IPv4 address at your provider. Then run the line again."
    stop "This server could not use $host over HTTPS, where the hub takes its releases: the line above says why. If it \
cannot connect to $host, let it make outgoing HTTPS connections to $host. Then run the line again."
}

releases_answer() {  # One `git ls-remote` of $releases (releases_reach). It succeeds when the upstream answers; else
                     # it says git's last line, or why there is none.
    got=0
    # shellcheck disable=SC2086
    said=$(GIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null $limit git ls-remote -q "$releases" HEAD 2>&1 \
        >/dev/null </dev/null) || got=$?
    [ "$got" != 0 ] || return 0
    last=$(printf '%s\n' "$said" | sed '/^$/d' | tail -n 1)
    if [ -n "$last" ]; then say "  git: $last"
    elif [ "$got" = 124 ]; then say "  git: no answer within 60 seconds"
    else say "  git: it stopped with status $got and gave no reason"
    fi
    return 1
}

ipv4_route() {  # This server has a default IPv4 route (as ServerCheck.script reads it).
    awk 'NR > 1 && $2 == "00000000" {f = 1} END {exit !f}' "$root/proc/net/route" 2>/dev/null
}

failed_links() {  # The links whose setup systemd-networkd marks failed: the last of networkctl's five columns
                  # (IDX LINK TYPE OPERATIONAL SETUP; read on systemd 255 and 259, and the same columns in the
                  # source of 249, 252 and 257), read with no root. Only a plain name (letters, digits, `_`, `.` and
                  # `-`); nothing where networkctl is not there, or where networkd manages no link.
    command -v networkctl >/dev/null 2>&1 || return 0
    networkctl list --no-legend --no-pager 2>/dev/null \
        | awk 'NF == 5 && $5 == "failed" && $2 ~ /^[A-Za-z0-9][A-Za-z0-9_.-]*$/ {print $2}'
}

relink() {  # $1: the links that systemd-networkd marks failed (failed_links). Sets each up again with `networkctl
            # reconfigure`, then reads the IPv4 route at 10, 30 and 60 seconds: the lease can come some time after the
            # new setup (on 21 November 2026 a read 20 seconds after it still showed none). It succeeds when the route
            # is there, and leaves the links' names in $relinked. Only for a failed link, and only when the IPv4 route
            # is gone: `networkctl reconfigure` applies the whole setup of a link again, and while the DHCP server
            # does not answer it takes the link's address away, also one that KeepConfiguration=dhcp keeps (measured
            # on systemd 255, 21 November 2026).
    taken=""
    for link in $1; do
        relinked="${relinked:+$relinked, }$link"
        say "  systemd-networkd's setup of $link failed, so this line sets it up again (networkctl reconfigure $link)"
        if said=$(networkctl reconfigure "$link" 2>&1); then
            taken=yes
        else
            say "  networkctl reconfigure $link failed${said:+: $(printf '%s\n' "$said" | sed '/^$/d' | tail -n 1)}"
        fi
    done
    [ -n "$taken" ] || return 1
    waited=0
    for pause in 10 20 30; do
        sleep "$pause"
        waited=$((waited + pause))
        if ipv4_route; then
            say "  the IPv4 route is back, $waited seconds after the new setup"
            return 0
        fi
    done
    say "  still no IPv4 route $waited seconds after the new setup"
    return 1
}

packages() {
    heading "base packages"
    missing=""
    wanted=$PACKAGES
    [ "${cloud:-no}" = no ] || wanted="$PACKAGES ${CLOUD_PACKAGES:-}"
    for p in $wanted; do
        dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing="$missing $p"
    done
    if [ -z "$missing" ]; then
        say "  every package is installed"
        return 0
    fi
    if [ "$check" = yes ]; then
        plan "apt-get update, then apt-get install$missing"
        return 0
    fi
    say "  installing$missing"
    export DEBIAN_FRONTEND=noninteractive
    # A step that fails stops with our own sentence (InstallCause "packages"), which the app tries again by itself
    # (InstallRetry): a mirror can fail for a moment. apt's own words stay in the lines above it.
    apt_update || stop "The package lists could not be updated: apt-get update did not finish. A package mirror \
can fail for a moment: run the line again."
    # shellcheck disable=SC2086
    apt-get -o "DPkg::Lock::Timeout=$APT_LOCK_WAIT" install -y -q --no-install-recommends $missing </dev/null >/dev/null \
        || stop "The packages of this system could not be installed: apt-get install did not finish. A package mirror can \
fail for a moment: run the line again."
}

hub_user() {
    heading "the user $HUB_USER: locked password, no sudo, its services run after logout"
    if id -u "$HUB_USER" >/dev/null 2>&1; then
        say "  the user $HUB_USER is there"
    else
        # NEW_HUB_MARK, but not over a home folder that an earlier user of this name left: useradd keeps such a
        # folder, and its files would be this user's own.
        left=no
        [ ! -e "$home" ] || left=yes
        act useradd --create-home --shell /bin/bash --user-group "$HUB_USER"
        [ "$check" = yes ] || [ "$left" = yes ] || : > "$NEW_HUB_MARK"
    fi
    if [ "$check" = yes ]; then act passwd -l "$HUB_USER"; else passwd -l "$HUB_USER" >/dev/null; fi
    act chmod 700 "/home/$HUB_USER"
    for g in sudo admin wheel; do
        [ "$check" = yes ] || gpasswd -d "$HUB_USER" "$g" >/dev/null 2>&1 || true
    done
    plan "take $HUB_USER out of the groups sudo, admin and wheel"
    act loginctl enable-linger "$HUB_USER"
    [ "$check" = yes ] && return 0
    uid=$(id -u "$HUB_USER")
    i=0
    while [ ! -d "/run/user/$uid" ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i + 1)); done
    [ -d "/run/user/$uid" ] || stop "the user services of $HUB_USER are not reachable (/run/user/$uid). Check \
lingering: loginctl show-user $HUB_USER -p Linger"
}

network() {
    [ "${cloud:-no}" = no ] || return 0         # a cloud hub has no Tailscale: cloud_prepare
    heading "the private network (Tailscale)"
    if [ "$check" = yes ]; then
        command -v tailscale >/dev/null 2>&1 || plan "install Tailscale from https://tailscale.com/install.sh"
        plan "read the Tailscale auth key on standard input into a file that only root can read, then run: \
tailscale up --reset --auth-key=file:<that file>${hostname:+ --hostname=$hostname} --accept-dns=false \
--timeout=${TAILSCALE_UP_WAIT}s"
        plan "take this machine's address from: tailscale ip -4"
        address="100.64.0.1"
        say "  check only: the plan below uses $address as this machine's address"
        return 0
    fi
    if ! command -v tailscale >/dev/null 2>&1; then
        say "  installing Tailscale"
        # Tailscale's installer runs apt-get with no wait for apt's lock, which the first updates of a new server hold:
        # each try waits for the lock first. A try counts only when `tailscale` is there after it, because `sh` ends
        # with 0 when curl gives it no script. A try that fails (the updates got in its way, or curl got nothing) is
        # made again, three times at most (hub.py TAILSCALE_INSTALL, and the Mac app's InstallPlan.tailscaleInstall).
        export DEBIAN_FRONTEND=noninteractive
        try=1
        while :; do
            apt-get -o "DPkg::Lock::Timeout=$APT_LOCK_WAIT" -q install </dev/null >/dev/null 2>&1 || true
            curl -fsSL https://tailscale.com/install.sh | sh >/dev/null && command -v tailscale >/dev/null 2>&1 && break
            [ "$try" -lt 3 ] || stop "Could not install Tailscale."
            try=$((try + 1))
            sleep 20
        done
    fi
    if tailscale status >/dev/null 2>&1; then
        say "  this machine is on the private network already"
    else
        printf 'Founderizer: paste this fleet'\''s Tailscale auth key and press Enter (it is not shown): '
        keydir=$(mktemp -d /root/.fleet-hub-install.XXXXXX) || stop "Could not make a folder for the auth key."
        chmod 700 "$keydir"
        trap 'rm -rf "$keydir"' EXIT INT TERM
        stty -echo 2>/dev/null || true
        IFS= read -r key || { stty echo 2>/dev/null || true; stop "No Tailscale auth key came in. Run the line in a \
terminal on this server and paste the key."; }
        stty echo 2>/dev/null || true
        printf '\n'
        [ -n "$key" ] || stop "No Tailscale auth key came in."
        ( umask 077; printf '%s\n' "$key" > "$keydir/authkey" )
        key=""
        unset key
        # --reset: a `tailscale up` before this one (a join line that waited for a sign-in, or this line with another
        # --hostname) left its settings, and Tailscale refuses a `tailscale up` that does not name each of them again.
        # This line runs only when `tailscale status` fails: Tailscale has no login, it waits for a sign-in or for an
        # admin, or somebody stopped it. --reset then also removes the settings of a stopped Tailscale, which a hub does
        # not need: hubsetup.py's harden step sets auto-update after this step.
        tailscale up --reset --auth-key="file:$keydir/authkey" ${hostname:+--hostname="$hostname"} --accept-dns=false \
            --timeout="${TAILSCALE_UP_WAIT}s" \
            || { rm -rf "$keydir"; stop "Tailscale did not join with that auth key. If Tailscale asked you to approve \
this machine, approve it in the fleet's Tailscale admin console. Else make a new key there. Then run the line again."; }
        rm -rf "$keydir"
        trap - EXIT INT TERM
        say "  this machine joined the private network${hostname:+ as $hostname}"
    fi
    address=$(tailscale ip -4 2>/dev/null | head -n 1)
    case "$address" in
        100.*) say "  this hub's address is $address" ;;
        *) stop "Tailscale gave no address for this machine. Check: tailscale status" ;;
    esac
}

firewall() {    # before the claim: the owner's Mac must reach port $port while the install runs. SSH too comes in over
                # the private network only, which this machine joined in the step before (hubsetup.py firewall).
                # Then the hub's ports for their own users (hubsetup.py ports, ports.py): from here on, and from each
                # start of the server on, no user but $HUB_USER and root answers on 8765 and 9418, and none but the
                # connect gate's user and root on 127.0.0.1:8767. Before the claim and before the users' services,
                # so that an agent's user never answers there as the hub. As root, from the copy this script runs
                # from, as the firewall.
    [ "${cloud:-no}" = no ] || return 0         # a cloud hub has no Tailscale: cloud_prepare
    heading "the firewall: the private network only"
    if [ "$check" = yes ]; then
        plan "let everything on tailscale0 in, deny other incoming traffic, remove the public SSH rule of an earlier \
Founderizer, and turn the firewall on: SSH then reaches this server over the private network only; a firewall that \
is off now keeps open the ports that answer from the internet now"
        plan "run: python3 $tree/hubsetup.py ports --hub-user $HUB_USER --hub-port $port, which keeps the hub's \
ports for their own users: a kernel rule (nftables) drops each answer from port $port or 9418 of a user that is not \
$HUB_USER or root, and from 127.0.0.1:8767 of a user that is not the connect gate's or root; a unit of root's loads it \
at each start of the server, before the users' services, and no user's services and no connect gate start \
without it; and \
$HUB_USER and the connect gate's user may run one root command with sudo, which ends another user's listener on \
those ports"
        return 0
    fi
    python3 "$tree/hubsetup.py" firewall \
        || stop "the firewall of this server could not be set: the line above says why. Run the line again."
    python3 "$tree/hubsetup.py" ports --hub-user "$HUB_USER" --hub-port "$port" </dev/null \
        || stop "the step of the hub's ports for $HUB_USER did not end: the line above says why. Run the line again."
}

cloud_prepare() {   # --cloud, in the place of the private network and the firewall: the cloud hub's root steps
                    # before its hub is installed (hubsetup.py cloud-first-boot --no-callback, which posts nothing
                    # yet), the hub's ports for their own users, as in the firewall step, and then hub.json's private
                    # address, fleet id and name (cloud-hub-info, which checks each one, so this shell parses no
                    # JSON). Between them, its own table (cloud_lockdown.py install, from hub.json): in on the private
                    # network only the hub's port, and the metadata service for root alone, at each start too. As
                    # root, from the copy this script runs from, as the firewall.
    [ "${cloud:-no}" = yes ] || return 0
    heading "this cloud hub's root steps: the owner's proof, the firewall, no SSH, its certificates and its gate"
    if [ "$check" = yes ]; then
        plan "run: python3 $tree/hubsetup.py cloud-first-boot --hub-user $HUB_USER --no-callback, which checks the \
owner's signed statement and the first device's request in first-boot.json, then makes the clock, the users, the \
folders, the first hour's restart hold, the firewall (443 from anywhere for the gate, the hub's port from the fleet's \
private range, no SSH), no sshd and root's password locked, root's own clone, the Hub CA, the server certificate, \
hub.json, the first owner certificate, the central vault, no git service, and the gate with its certificate's renewal \
timer; it posts nothing to the platform yet, and root's maintenance timer waits for the run after the hub's start"
        plan "run: python3 -I $tree/cloud_lockdown.py install, which closes the private network but for the hub's \
port from the fleet's private range, and the metadata service to every user but root, now and at each start"
        plan "run: python3 $tree/hubsetup.py ports --hub-user $HUB_USER --hub-port $port, which keeps the hub's \
ports for their own users, as on every hub"
        plan "read this hub's private address, its fleet's id and its name from hub.json: python3 $tree/hubsetup.py \
cloud-hub-info"
        address=10.0.0.2
        say "  check only: the plan below uses $address as this hub's private address"
        return 0
    fi
    python3 "$tree/hubsetup.py" cloud-first-boot --hub-user "$HUB_USER" --no-callback </dev/null \
        || stop "this cloud hub's root steps did not end: the line above says why. The first boot runs the line again."
    python3 -I "$tree/cloud_lockdown.py" install </dev/null \
        || stop "this cloud hub's private network could not be closed: the line above says why. The first boot runs \
the line again."
    python3 "$tree/hubsetup.py" ports --hub-user "$HUB_USER" --hub-port "$port" </dev/null \
        || stop "the step of the hub's ports for $HUB_USER did not end: the line above says why. Run the line again."
    said=$(python3 "$tree/hubsetup.py" cloud-hub-info </dev/null) \
        || stop "hub.json of this cloud hub could not be read: the line above says why. Run the line again."
    address=$(printf '%s\n' "$said" | sed -n 's/^address=//p')
    cloud_fleet=$(printf '%s\n' "$said" | sed -n 's/^fleet=//p')
    cloud_name=$(printf '%s\n' "$said" | sed -n 's/^name=//p')
    case "$address" in ''|*[!0-9.]*) stop "hub.json gave no private address of this hub." ;; esac
    case "$cloud_fleet" in ''|*[!0-9a-f]*) stop "hub.json gave no fleet id." ;; esac
    [ "${#cloud_fleet}" -eq 16 ] || stop "hub.json gave no fleet id."
    case "$cloud_name" in ''|*[!a-z0-9.-]*) stop "hub.json gave no name of this hub." ;; esac
    say "  this hub is $cloud_name, at $address on its fleet's private network"
}

repository() {
    heading "the Founderizer repository on this hub: the bare repository and the hub's checkout"
    if [ "$check" = yes ]; then
        plan "make the bare repository $bare from $tree, with main and config at its commit: it is the origin that \
every worker and joined server of this fleet fetches from"
        plan "clone it to $kit, the hub's checkout, on the configuration ref config"
        plan "give both to $HUB_USER"
        if [ "${cloud:-no}" = yes ]; then
            plan "leave root's own clone $ROOT_KIT to the cloud hub's root steps, which made it, and to root's \
maintenance timer, which brings it to each signed release"
            return 0
        fi
        plan "run: python3 $tree/hubsetup.py kit-clone, which keeps root's own clone of the code in $ROOT_KIT; with \
--first on a hub that this install makes (it made the user $HUB_USER itself, and has run nothing as that user): the \
clone is then a clone of $tree at its commit, which root alone can write. \
The steps that your app runs as root on this server run from that clone, and never from a folder that $HUB_USER can \
change"
        return 0
    fi
    # A hub that this install makes: the step of the hub's user made that user itself (its mark is there, in a
    # folder that only root can write), and neither the hub's repository nor its checkout is there yet. This script
    # has run nothing as the hub's user then, and that user has no file of its own that could run, so "this hub has
    # taken no release" is root's own knowledge, and not something that the hub's user shows. The two folders alone
    # do not say it: they are the hub user's, which can move them away.
    new_hub=no
    if [ -e "$NEW_HUB_MARK" ] && [ ! -e "$bare" ] && [ ! -e "$kit" ]; then new_hub=yes; fi
    python3 "$tree/hubsetup.py" repository --tree "$tree" --bare "$bare" --kit "$kit" \
        || stop "the hub's own repository could not be made."
    chown -R "$HUB_USER:$HUB_USER" "$bare" "$kit"
    # A cloud hub's root clone is its root steps' (cloud-first-boot made it, and root's maintenance timer moves it),
    # so kit-clone has nothing to make here.
    if [ "${cloud:-no}" = yes ]; then
        say "  root's own clone of the code is $ROOT_KIT, which this cloud hub's root steps keep"
        rm -f "$NEW_HUB_MARK"
        return 0
    fi
    # Root's own clone of the code (hubsetup.py kit_clone), which each root step of the owner's app runs from. Until
    # 15 November 2026 nothing made the first clone, and each of those steps stopped on a new hub. On a hub that this
    # install makes, --first makes the clone from this script's own tree, at its commit. On any other hub the word
    # is not given: kit-clone takes the hub's signed release, as the app's steps do, and makes no first clone without
    # one. The hub works without the clone, so a run that cannot make it goes on: the tree is not root's alone (a
    # copy outside /root), or git failed. Its reason is said without the installer's stop mark, which the owner's
    # app reads as a stopped install. The mark goes in each case, before this script runs anything as the hub's user.
    first=""
    [ "$new_hub" = no ] || first="--first"
    # shellcheck disable=SC2086
    if said=$(python3 "$tree/hubsetup.py" kit-clone --hub-user "$HUB_USER" $first </dev/null 2>&1); then
        printf '%s\n' "$said" | sed 's/^Founderizer: /Founderizer:   /'
    else
        # the whole reason, from the stop mark on, as one line; a run that printed no mark gives its last line
        why=$(printf '%s\n' "$said" | sed -n '/^Founderizer install stopped: /,$p' \
            | sed 's/^Founderizer install stopped: //' | tr '\n' ' ')
        [ -n "$why" ] || why=$(printf '%s\n' "$said" | tail -n 1)
        say "  root's own clone of the code was not made in this run: $why"
    fi
    rm -f "$NEW_HUB_MARK"
}

first_team() {
    if [ "${cloud:-no}" = yes ]; then
        cloud_team
        return 0
    fi
    heading "the first team.json, and the owner's own Mac"
    if [ "$check" = yes ]; then
        if [ "$manager_later" = yes ]; then
            plan "write $kit/team.json: the hub machine at $address, and one manager with no server yet (\"placed\": \
false), runtime $runtime until its setup in the app chooses one, \"vault\": \"none\", and no credential of any kind"
        else
            plan "write $kit/team.json: the hub machine at $address, one manager agent on it with runtime $runtime and \
\"vault\": \"none\", and no credential of any kind"
        fi
        # a hub that is there keeps its manager's name, and --reclaim is for such a hub
        if [ -n "${manager_name:-}" ] && [ "$reclaim" = no ]; then
            plan "name the manager $manager_name: its entry in team.json, and its profile \
$kit/profiles/$manager_name.md, which is the published profiles/manager.md with that name in its title"
        fi
        [ "${hub_shared:-no}" = no ] || plan "write \"hub\": {\"shared\": true} and this server's own entry in \
\"servers\" there: the owner chose one server for all, so this server takes agents"
        [ -z "${shape_step:-}" ] || plan "write \"shape\": {\"step\": \"$shape_step\"} there: the step of the \
fleet's servers that the owner chose"
        plan "make a one-time claim code, print the line for the owner's Mac, and serve it on $address:$port until \
that Mac sends the code back; its address becomes addresses.owner"
        [ "$reclaim" = no ] || plan "stop the service fleet-hub of a hub that runs for the time of that claim, because \
the claim listens on the hub's own address and port, and start it again when the claim ends, also when no Mac claims \
in time; the hub then serves the owner's pages to the new address and refuses the one from before"
        [ "$reclaim" = no ] || plan "hold the lock of $PAUSE_MARK, a file of root's alone, for the time of that claim: \
the hub's port command then says that the claim pauses the hub"
        plan "commit team.json on config and push it to $bare"
        return 0
    fi
    sshd_folder
    # the SSH port team.json records (-C: a Match block of sshd_config then stops no read, SSHD_RUN)
    ports=$(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null | awk '$1 == "port" {print $2}' | sort -u)
    [ -n "$ports" ] || ports=22
    zone=""
    [ -z "$timezone" ] || zone="--timezone $timezone"
    more=""
    [ "$reclaim" = no ] || more="--reclaim"
    [ "$manager_later" = no ] || more="$more --manager-later"
    # The hub's own copy of hubsetup.py runs the claim, and a checkout that an earlier release left on this server has
    # a copy from before the two options below. So this step asks that copy what it knows, and reads its whole answer.
    #   --manager-name: the old copy would stop on the option with words that say nothing to the owner, so the step
    #   stops here with the reason. It never goes on without the name: a manager gets its name once.
    #   --shared: a hub that is there keeps its rule, so the step goes on without the word and says so, and the step
    #   of the server service then has nothing to do.
    if [ -n "${manager_name:-}" ] || [ "${hub_shared:-no}" = yes ] || [ -n "${shape_step:-}" ]; then
        known=$(as_user python3 "$kit/hubsetup.py" claim --help 2>&1) \
            || stop "the hub's own copy of hubsetup.py in $kit did not answer, so the owner claim cannot start. It \
said: $known"
        if [ -n "${manager_name:-}" ]; then
            case "$known" in
                *--manager-name*) more="$more --manager-name $manager_name" ;;
                *) stop "the copy of Founderizer in $kit is from before the option --manager-name, so this run \
cannot give the manager that name. A hub that has its owner keeps the name of its manager: run the line again without \
--manager-name. Where the install did not reach its owner claim yet, a run without the option names the manager \
\"manager\" for good: use a new server if you want another name." ;;
            esac
        fi
        if [ "${hub_shared:-no}" = yes ]; then
            case "$known" in
                *--shared*) more="$more --shared" ;;
                *) say "  the copy of Founderizer in $kit is from before one server for all, so this hub keeps its \
rule: no new agent goes onto its own server"
                   hub_shared=no
                   shape_step="" ;;
            esac
        fi
        # --shape-step: a hub that is there keeps the step that it has, or none, so the step goes on without it.
        if [ -n "${shape_step:-}" ]; then
            case "$known" in
                *--shape-step*) more="$more --shape-step $shape_step" ;;
                *) say "  the copy of Founderizer in $kit is from before the kept step of the fleet's servers, so \
this hub keeps none" ;;
            esac
        fi
    fi
    # The claim listens on this hub's own address and port. On a hub that runs (--reclaim: the owner's Mac is lost, or
    # it has a new address) the claim itself stops fleet-hub for its time and starts it again in every case, so no
    # service is stopped here (hubsetup.py HubPause). It is the hub's own copy of hubsetup.py that runs, so an older
    # copy of this script gets that too.
    # A second claim stops the hub and listens on its port for its time. Root holds the lock of PAUSE_MARK for that
    # time, a file in /run that only root can open: the hub's port command (ports.py, the holder) then says that the
    # claim pauses the hub, so that a start of the hub in that time can end quietly. The lock goes with this process
    # in every case, also with a kill, and a start of the server empties /run. The claim runs as the hub's user and
    # does not get the file (9>&-).
    if [ "$reclaim" = yes ]; then
        (umask 077 && : >> "$PAUSE_MARK") \
            || stop "$PAUSE_MARK could not be made: the disk or its rights refused it. Run the line again."
        exec 9>>"$PAUSE_MARK"
        flock -w 10 9 || stop "another second claim runs on this server: let it end, then run the line again."
    fi
    # shellcheck disable=SC2086
    as_user python3 "$kit/hubsetup.py" claim --address "$address" --port "$port" --out "$kit/team.json" \
        --runtime "$runtime" --ssh-user "$HUB_USER" --ssh-port "$(printf '%s' "$ports" | head -n 1)" \
        --wait "$claim_wait" --commit $zone $more 9>&- \
        || stop "the owner claim did not finish: the line above says why."
    if [ "$reclaim" = yes ]; then
        rm -f "$PAUSE_MARK"
        exec 9>&-
    fi
}

cloud_team() {  # --cloud: a cloud hub's first team.json with no claim (hubsetup.py cloud-team), because no address
                # is the owner's on a cloud hub: the owner is the certificate of the owner's device, through the gate.
                # As the hub's user, from the hub's own checkout, as the claim runs. A cloud team.json of this hub
                # that is there stays as it is, with its fleet: a run again never writes a first team.json over it.
    heading "the first team.json: the owner by certificate, and the manager with no server yet"
    if [ "$check" = yes ]; then
        plan "write $kit/team.json: the hub machine at $address, the fleet's private address from hub.json, the owner \
\"cloud-owner\" (the certificate of the owner's device, through the gate), and one manager with no server yet \
(\"placed\": false), runtime $runtime until its setup in the app chooses one, \"vault\": \"none\", no credential of \
any kind and no SSH; a cloud team.json of this hub that is there stays as it is"
        plan "run as $HUB_USER: python3 $kit/hubsetup.py cloud-team --out $kit/team.json --port $port --runtime \
$runtime --commit"
        plan "commit team.json on config and push it to $bare"
        return 0
    fi
    more=""
    [ -z "$timezone" ] || more="--timezone $timezone"
    [ -z "${manager_name:-}" ] || more="$more --manager-name $manager_name"
    [ -z "${shape_step:-}" ] || more="$more --shape-step $shape_step"
    # shellcheck disable=SC2086
    as_user python3 "$kit/hubsetup.py" cloud-team --out "$kit/team.json" --port "$port" --runtime "$runtime" \
        --commit $more </dev/null \
        || stop "the first team.json of this cloud hub could not be written: the line above says why. Run the line \
again."
}

services() {
    if [ "${cloud:-no}" = yes ]; then
        # A cloud hub serves its code over the hub's own port with a key, and runs no git service (cloud-first-boot
        # stopped one that was there: hub.json git_daemon false).
        names="hub channels"
        heading "the services fleet-hub and fleet-channels"
    else
        names="hub git channels"
        heading "the services fleet-hub, fleet-git and fleet-channels"
    fi
    if [ "$check" = yes ]; then
        if [ "$names" = "hub channels" ]; then
            plan "run: python3 $kit/fleet.py service hub"
            plan "run: python3 $kit/fleet.py service channels, the chat apps bridge"
            plan "run: systemctl --user enable --now fleet-hub fleet-channels, as $HUB_USER"
            plan "write no git service: a cloud hub serves its code over its own port, with a key"
            return 0
        fi
        plan "run: python3 $kit/fleet.py service hub and git"
        plan "run: python3 $kit/fleet.py service channels, the chat apps bridge"
        plan "run: systemctl --user enable --now fleet-hub fleet-git fleet-channels, as $HUB_USER"
        plan "leave each agent to its own user, in the next step: no agent's session runs as $HUB_USER"
        return 0
    fi
    for name in $names; do
        as_user python3 "$kit/fleet.py" service "$name" >/dev/null \
            || stop "Could not write the fleet-$name service. Run it by hand to see why: \
runuser -u $HUB_USER -- python3 $kit/fleet.py service $name"
        as_user systemctl --user enable "fleet-$name.service" >/dev/null 2>&1 || true
        # The hub's unit is Type=notify (lifecycle.HUB_WATCH): a restart that waits ends only at its READY=1, after
        # its migrations, and fails when its first try ends before it. --no-block: the reads below judge its start.
        # fleet-channels is After=fleet-hub.service (channels.unit_text), so its restart's job waits for the hub's
        # start job, until that READY=1: it gets --no-block too.
        if [ "$name" = hub ] || [ "$name" = channels ]; then
            as_user systemctl --user restart --no-block "fleet-$name.service"
        else
            as_user systemctl --user restart "fleet-$name.service"
        fi || stop "fleet-$name did not start. Look at: runuser -u $HUB_USER -- systemctl --user status fleet-$name"
    done
    i=0
    while [ "$i" -lt 20 ]; do
        as_user systemctl --user is-active -q fleet-hub && break
        sleep 1
        i=$((i + 1))
    done
    # still in its start (activating): its migrations, or the unit's restart 5 s after a first try that ended; the
    # install's later reads of GET /health wait for its answer
    # Read the state and exit code together. READY may arrive after the last quiet poll.
    if ! hub_state=$(as_user systemctl --user is-active fleet-hub); then
        [ "$hub_state" = activating ] \
            || stop "fleet-hub is not running. Look at: runuser -u $HUB_USER -- systemctl --user status fleet-hub"
    fi
    if [ "$names" = "hub channels" ]; then
        say "  systemd accepted the start requests for fleet-hub and fleet-channels"
    else
        say "  systemd accepted the start requests for fleet-hub, fleet-git and fleet-channels"
    fi
}

agents() {      # each agent of this machine under its own OS user: its checkout, its runtime and its service, so
                # that its runtime credential and its vault token are in a home no other agent can open. Root reads
                # the list with the copy this script runs from, never with the hub user's checkout (agent_users).
    [ "${cloud:-no}" = no ] || return 0         # a cloud hub runs no agent
    heading "each agent of this machine, under its own OS user"
    if [ "$check" = yes ]; then
        plan "read this machine's agents: python3 $tree/hubsetup.py agent-list --team $kit/team.json"
        plan "for each agent, as its own user fleet-<agent>: clone git://$address/$repo_name.git on the \
configuration ref into /home/fleet-<agent>/fleet-<agent>, install its runtime into that user's own ~/.local/bin, \
write its service with fleet.py service <agent>, and enable and start it in that user's own systemd manager"
        if [ "$manager_later" = yes ]; then
            plan "find none on a new hub: the manager gets a server of its own in its setup in the app"
        fi
        plan "sign in to nothing: the owner signs each agent in from the app, and only they can"
        return 0
    fi
    list=$(mktemp) || stop "Could not make a temporary file."
    # shellcheck disable=SC2064
    trap "rm -f $list" EXIT INT TERM
    python3 "$tree/hubsetup.py" agent-list --team "$kit/team.json" > "$list" \
        || stop "The agents of this machine could not be read from $kit/team.json."
    if [ ! -s "$list" ]; then
        rm -f "$list"
        trap - EXIT INT TERM
        say "  no agent runs on this server: each agent gets a server of its own in Founderizer"
        return 0
    fi
    while read -r agent agent_runtime user; do
        [ -n "$agent" ] || continue
        say "  $agent, as the user $user"
        uid=$(id -u "$user") || stop "The OS user $user of $agent is not there. Run the line again."
        i=0
        while [ ! -d "/run/user/$uid" ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i + 1)); done
        [ -d "/run/user/$uid" ] || stop "The user services of $user are not reachable (/run/user/$uid). Check \
lingering: loginctl show-user $user -p Linger"
        folder="/home/$user/fleet-$agent"
        if [ -d "$folder/.git" ]; then
            take "$folder" as_agent "$user" || say "  $folder could not update; it stays as it is"
        else
            fleet_clone "git://$address/$repo_name.git" "$folder" as_agent "$user" \
                || stop "The checkout of $agent could not be cloned from git://$address/$repo_name.git as a tree of \
the fleet. Check that fleet-git runs: runuser -u $HUB_USER -- systemctl --user status fleet-git. From the hub's last \
step of the keyed configuration ref, git:// gives only the code."
        fi
        # The mark of a checkout that Founderizer made (server.py mark and ours), as the agent's own user: the server
        # service of a hub whose own server takes agents reads it before it prepares another AI provider for this
        # agent, renames it or moves it back, and without it each of those jobs stopped on "was not made by
        # Founderizer". A checkout of an earlier run gets it too; a mark that is there stays as it is.
        as_agent "$user" sh -c '[ -e "$1" ] || printf "%s\n" "$2" > "$1"' sh "$folder/.git/fleet-server" "$agent" \
            </dev/null || say "  $folder could not be marked as Founderizer's"
        as_agent "$user" python3 "$folder/hubsetup.py" runtime --runtime "$agent_runtime" </dev/null \
            || stop "$agent_runtime did not install for $agent. Install it as $user, then run the line again."
        as_agent "$user" python3 "$folder/fleet.py" service "$agent" >/dev/null </dev/null \
            || stop "Could not write the fleet-$agent service. Run it by hand to see why: \
runuser -u $user -- python3 $folder/fleet.py service $agent"
        as_agent "$user" systemctl --user enable "fleet-$agent.service" >/dev/null 2>&1 || true
        as_agent "$user" systemctl --user restart "fleet-$agent.service" \
            || stop "fleet-$agent did not start. Look at: runuser -u $user -- systemctl --user status fleet-$agent"
    done < "$list"
    rm -f "$list"
    trap - EXIT INT TERM
    say "  every agent of this machine runs as its own user, and none of them as $HUB_USER"
}

checks() {
    heading "the checks the owner can act on"
    if [ "$check" = yes ]; then
        plan "run: python3 $kit/hubsetup.py check --address $address --port $port --no-selftest (GET /health; \
verify, the last step, runs selftest.py)"
        if [ "${cloud:-no}" = yes ]; then
            plan "print no address to paste: the owner's devices reach a cloud hub through its gate alone"
        else
            plan "print the hub's address as the line to paste in Founderizer"
        fi
        return 0
    fi
    as_user python3 "$kit/hubsetup.py" check --address "$address" --port "$port" --kit "$kit" --no-selftest \
        || stop "the hub is installed but it does not answer. Look at: \
runuser -u $HUB_USER -- systemctl --user status fleet-hub"
    if [ "${cloud:-no}" = yes ]; then
        say "  the hub answers at http://$address:$port on the fleet's private network; the owner's devices reach it \
through its gate alone"
        return 0
    fi
    # The hub works from here: the owner can paste the address while the last step installs the security updates.
    say "  the hub is yours at http://$address:$port — the next step only hardens this server"
}

updates() {     # unattended security updates on, then the pending ones once; never a restart of the server. They run as
                # apt's own two daily services (apt_daily), as in the join, so apt records the run as its timers do
                # (upgrade-stamp, which this server's own reading gives the hub as the time of its last good security
                # update): a bare unattended-upgrade installs the same and records nothing until the first daily run
                # (point 9 of the review of 20 November 2026).
    heading "security updates"
    if [ "$check" = yes ]; then
        if [ "${cloud:-no}" = yes ]; then
            plan "turn unattended security updates on and start the pending ones in the background: the first \
hour's restart hold keeps the server from a restart after them"
        else
            plan "turn unattended security updates on and install the pending ones once, without restarting the \
server"
        fi
        return 0
    fi
    printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
        > /etc/apt/apt.conf.d/20auto-upgrades
    systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
    eval "$(apt-config shell AUTO_REBOOT Unattended-Upgrade::Automatic-Reboot/b)"
    if [ "${AUTO_REBOOT:-false}" = true ]; then
        say "  security updates are on; this server restarts by itself after updates, so they install in its daily run"
        return 0
    fi
    # A cloud hub's first boot ends at the platform's callback, and its first hour's restart hold (cloud-first-boot)
    # keeps the server from a restart after the updates in that hour.
    if [ "${FLEET_UPDATES_BACKGROUND:-}" = 1 ] || [ "${cloud:-no}" = yes ]; then
        say "  security updates are on; pending updates run in the background"
        systemctl start --no-block apt-daily.service apt-daily-upgrade.service </dev/null >/dev/null 2>&1 || true
        return 0
    fi
    say "  security updates are on; installing the pending ones (this can take some minutes)"
    apt-get -o "DPkg::Lock::Timeout=$APT_LOCK_WAIT" -q install </dev/null >/dev/null 2>&1 || true
    apt_daily || say "  some security updates did not install now; the daily run tries again"
    [ ! -f /var/run/reboot-required ] || say "  this server needs a restart for its updates; restart it when it has \
no work"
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

harden() {      # this server's own hardening, the same as each server that joins gets (join.sh): SSH takes keys only
                # with no X11 forwarding, npm takes no package version newer than seven days, Tailscale updates
                # itself, the memory gets a swap file and one limit for all users' processes together, and the
                # server restarts by itself after a kernel panic and when systemd stops (hubsetup.py harden). Each
                # part checks first and says what it did. A part that cannot be done
                # leaves the server as it was, and none of them stops the install. It comes after the security
                # updates: this server's firewall came long before them. As root, it runs the copy this script runs
                # from, as the firewall does, and never the hub user's checkout. Until 14 November 2026 only the join had this step, so the first
                # server of a fleet kept the SSH settings of its image. A second claim (--reclaim) leaves it out: its
                # owner's Mac may be lost, the only SSH key of this server can be that Mac's, and a server that then
                # takes keys only would let its owner in through its provider's console alone.
    heading "this server's own hardening"
    if [ "$reclaim" = yes ]; then
        [ -z "${owner_access:-}" ] || say "  a second claim leaves root's authorized_keys as it is: the word \
FLEET_OWNER_ACCESS goes with the first install's line, not with --reclaim"
        if [ "$check" = yes ]; then
            plan "leave this server's SSH, npm and Tailscale settings, its swap, its memory limit and its restart \
settings as they are: a second claim changes the owner's address and nothing else"
        else
            say "  a second claim leaves this server's own settings as they are; the line with no --reclaim takes \
this step"
        fi
        return 0
    fi
    if [ "$check" = yes ]; then
        [ -z "${owner_access:-}" ] || plan "run: python3 $tree/hubsetup.py owner-access --line '$owner_access', \
which adds the fleet's owner access key to root's authorized_keys where it is not there yet"
        plan "run: python3 $tree/hubsetup.py harden --user $HUB_USER"
        plan "make SSH take keys only, with no X11 forwarding, through one file in sshd's own folder, which sshd \
checks before it reloads (not where no account of this server has an SSH key, not when the session that runs it \
logged in over SSH with a password, and not where OpenSSH does not run); \
make npm take no package version newer than seven days, in npm's file for every user and in $HUB_USER's own, each \
where no such rule is; turn on Tailscale's own updates; add a swap file (/swapfile, as large as the memory and 4 GiB \
at most, with its line in /etc/fstab) where this server has no swap and its disk has the room; and give all users' \
processes together at most 85% of the memory, through one file of systemd's for user.slice, where this server sets \
no such limit itself; and have this server restart by itself 10 seconds after a kernel panic \
(/etc/sysctl.d/60-fleet-restart.conf) and when systemd stops for 10 minutes (the kernel's software watchdog, which \
fleet-watchdog.service loads at each start), each where this server has no such setting or watchdog of its own and \
is no container. A part that cannot be done leaves this server as it was"
        [ "${cloud:-no}" = no ] || plan "leave SSH off on this cloud hub: its sshd is stopped and masked, so the SSH \
part changes nothing, and it has no Tailscale to update"
        return 0
    fi
    # Before the hardening, which then counts it as a key of this server (hubsetup.py has_ssh_key).
    if [ -n "${owner_access:-}" ]; then
        python3 "$tree/hubsetup.py" owner-access --line "$owner_access" </dev/null \
            || say "  root's authorized_keys did not get the fleet's owner access key: the lines above say why"
    fi
    python3 "$tree/hubsetup.py" harden --user "$HUB_USER" </dev/null \
        || say "  the hardening of this server did not finish: the lines above say why"
}

tcp_window() {  # the apps read this hub every few seconds on one kept connection, and each answer keeps the TCP window
                # of the one before: Linux would start it again after a pause (hubsetup.py tcp). The hub works without
                # it, so it stops nothing. As root, it runs the copy this script runs from, as the firewall does, and
                # never the hub user's checkout.
    heading "the network: a kept connection keeps its speed"
    if [ "$check" = yes ]; then
        plan "run: python3 $tree/hubsetup.py tcp"
        plan "write /etc/sysctl.d/60-fleet-hub-tcp.conf, which sets net.ipv4.tcp_slow_start_after_idle to 0, and set \
that value now: an answer to the apps after a pause then needs one round trip and not six; a file of this server's \
own that sets the value keeps it"
        return 0
    fi
    python3 "$tree/hubsetup.py" tcp </dev/null \
        || say "  the TCP setting of this hub did not finish: the line above says why"
}

agent_helper() { # the two root commands of this machine, and the sudoers file that says who may run them. As root,
                 # from the copy this script runs from, as the firewall does, and never the hub user's checkout: the
                 # release check and the release keys that it copies into root's own folder are the ones that each
                 # later update of the vault broker trusts.
    [ "${cloud:-no}" = no ] || return 0         # a cloud hub runs no agent
    heading "the root helpers that make an agent's OS user and update this machine's vault broker"
    if [ "$check" = yes ]; then
        plan "run: python3 $tree/hubsetup.py agent-helper --user $HUB_USER --repo git://$address/$repo_name.git"
        plan "write /usr/local/sbin/fleet-agent-user, the one root command that makes the OS user of one agent, \
/usr/local/sbin/fleet-vault-program, which takes no argument and brings this machine's vault broker onto the \
vault.py of the fleet's configuration ref, and /etc/sudoers.d/fleet-agents, which lets $HUB_USER run those two \
commands and become the group fleet-agents and nothing else; the sudoers file is read by visudo -c before it is \
moved in"
        plan "let an agent the owner adds later from the app, which the server service installs without root, get a \
user of its own, so that fleet.py verify can read each agent (PRODUCT.md 4.1), and let a release that changed \
vault.py reach a vault broker on this machine, which no checkout holds"
        return 0
    fi
    python3 "$tree/hubsetup.py" agent-helper --user "$HUB_USER" --repo "git://$address/$repo_name.git" \
        || stop "the root helpers of this machine's agent users and its vault broker could not be put in place."
}

agent_users() {  # one OS user for each agent of this machine, so that no agent's home is readable by another's user.
                 # As root, from the copy this script runs from: of the hub's checkout it reads team.json alone, as
                 # data that the hub's own rule checks (hubsetup.read_team).
    [ "${cloud:-no}" = no ] || return 0         # a cloud hub runs no agent
    heading "one OS user for each agent of this machine"
    if [ "$check" = yes ]; then
        plan "run: python3 $tree/hubsetup.py agent-users --team $kit/team.json"
        plan "make the user fleet-<agent> for each agent team.json gives this machine: a locked password, no sudo, \
lingering on, the group fleet-agents, and the home /home/fleet-<agent> of mode 700 that belongs to it alone"
        plan "run each agent's session as that user, which the next steps install (PRODUCT.md 4.1)"
        return 0
    fi
    python3 "$tree/hubsetup.py" agent-users --team "$kit/team.json" \
        || stop "the OS users of this machine's agents could not be made."
}

hub_word() {    # true when this hub's own team.json has the owner's word for one server for all. A hub that is there
                # keeps its rule (the word counts at a hub's first install): for one that was installed without the
                # word, this says so one time, and the two steps of one server for all then do nothing. A run
                # without the word on a hub whose team.json has it (a second run of the line, which does not give the
                # word again) takes it from there, so its vault broker and its server service are made again too. A
                # plan, and a run that has no team.json yet, have the word of this run alone.
    if [ "$check" = yes ] || [ ! -f "$kit/team.json" ]; then
        [ "$hub_shared" = yes ]
        return
    fi
    # shellcheck disable=SC2016
    if as_user python3 -c 'import json, sys
sys.exit(0 if (json.load(open(sys.argv[1])).get("hub") or {}).get("shared") is True else 1)' "$kit/team.json" \
            </dev/null; then
        hub_shared=yes
        return 0
    fi
    [ "$hub_shared" = yes ] || return 1
    say "this hub was installed without the word FLEET_HUB_SERVER=shared, so no new agent goes onto its own \
server, and it gets no server service"
    hub_shared=no
    return 1
}

vault_broker() { # only where the owner chose one server for all (FLEET_HUB_SERVER=shared): this server's own vault
                 # broker, as each server that joins gets one (join.sh). Its own user keeps the key of the store and
                 # the key that opens sealed handovers, so that no agent of this server can read either. The agents
                 # that the owner adds here reach it through the group of their OS users, and the hub gives each one
                 # its vault when the broker has reported (hub.py default_access_sweep). Without it an agent here
                 # could use no login and no key. It comes before the first agent of this server starts, so that the
                 # hub reads the broker's key before any agent's code ran here. As root, it runs the copy this
                 # script runs from, as the firewall does, and never the hub user's checkout: that user can change
                 # each file there, and a program of it that root ran, or a vault.py of it that root installed, would
                 # give that user root. The broker's own update takes each later vault.py of the configuration ref,
                 # checked with root's own copies of the release check and keys (fleet-vault-program).
    [ "${cloud:-no}" = no ] || return 0         # a cloud hub runs no agent: its central vault is cloud_prepare's
    hub_word || return 0
    heading "this server's vault, kept by its own user: the agents that you add here use it"
    if [ "$check" = yes ]; then
        plan "run: python3 $tree/hubsetup.py vault --hub http://$address:$port --kit $tree"
        plan "make the user fleet-vault, install age, put the broker's program in a folder of root's, make its \
handover key and the fleet's own store on this server, and start fleet-vault.service: the store's key and the \
handover key belong to fleet-vault alone, and no agent of this server can read them"
        plan "read and change nothing of the owner's: no account, no token and no password"
        plan "run: python3 $tree/hubsetup.py vault-source --source local, which makes this server's vault program \
fetch a release from the repository that this hub serves, read as $HUB_USER. An install goes on when it stops"
        plan "run: python3 $tree/hubsetup.py key-swap, which switches on the key swap of this server's vault: an API \
key that has a site stays out of the agents' sessions. An install goes on when it stops"
        plan "run: python3 $tree/hubsetup.py egress, which switches on this server's outgoing gate: each connection \
and DNS question of an agent is recorded, and no host is refused. An install goes on when it stops"
        return 0
    fi
    python3 "$tree/hubsetup.py" vault --hub "http://$address:$port" --kit "$tree" </dev/null \
        || stop "The vault of this server could not be set up: the line above says why. Nothing of the owner's was \
read or changed. Run the line again."
    # The source of the vault program (vault.py configure --source local): the repository that this hub serves, read
    # as the hub's user, so that a release reaches the broker once the hub serves git:// no more. The install goes on
    # when it stops, and the program then keeps the source that it has.
    python3 "$tree/hubsetup.py" vault-source --source local </dev/null \
        || say "the install goes on, and this server's vault program keeps the source that it has."
    # The key swap (VAULT.md), from the installed vault program, as join.sh switches it on: the install goes on when
    # it stops, and this server then gives each API key to a session as a value.
    python3 "$tree/hubsetup.py" key-swap </dev/null \
        || say "the install goes on, and this server gives each API key to a session as a value."
    # The outgoing gate (vault.py configure --egress on), as join.sh switches it on: the install goes on when it
    # stops, and the agents of this server then connect with no record of their hosts.
    python3 "$tree/hubsetup.py" egress </dev/null \
        || say "the install goes on, and the agents of this server connect with no record of their hosts."
}

fleet_identity() {  # this fleet's own id, after the hub has answered, so its records are there to keep it in. A cloud
                    # hub's id is the platform's, in hub.json (--fleet): the hub keeps that one, and records of another
                    # fleet stop the line, because the hub then opens no cloud socket.
    heading "this fleet's own id"
    if [ "$check" = yes ]; then
        if [ "${cloud:-no}" = yes ]; then
            plan "run: python3 $kit/hubsetup.py fleet-id --fleet <hub.json's fleet id>"
            plan "keep the fleet's id that hub.json names, which the platform made, in the hub's key store, and stop \
when the store names another fleet"
        else
            plan "run: python3 $kit/hubsetup.py fleet-id"
            plan "make this fleet's id, sixteen hex characters, once and never again, and keep it in the hub's key \
store: it says nothing about its owner (PRODUCT.md 4.2)"
        fi
        plan "claim no entitlement with it: a claim key works once, so the app is the one caller of the claim \
(PRODUCT.md 4.5)"
        return 0
    fi
    if [ "${cloud:-no}" = yes ]; then
        as_user python3 "$kit/hubsetup.py" fleet-id --fleet "$cloud_fleet" </dev/null \
            || stop "this fleet's own id could not be kept: the line above says why."
        return 0
    fi
    as_user python3 "$kit/hubsetup.py" fleet-id || stop "this fleet's own id could not be made."
}

cloud_finish() {    # --cloud: the second run of the cloud hub's root steps (hubsetup.py cloud-first-boot), now that the
                    # hub runs: each step of the first run is done and stays as it is, and once the hub answers GET
                    # /health on its socket, read as the gate reads it, the platform gets the public Hub CA and the
                    # owner's certificate, and the callback token goes from first-boot.json; then cloud-init's copies
                    # of the user data go (cloud_lockdown.py scrub). As root, from the copy this script runs from.
    [ "${cloud:-no}" = yes ] || return 0
    heading "the platform: the Hub CA and the owner's certificate, once the hub answers on its socket"
    if [ "$check" = yes ]; then
        plan "run: python3 $tree/hubsetup.py cloud-first-boot --hub-user $HUB_USER, which finds each root step done, \
starts root's maintenance timer, waits up to 300 seconds for the hub's GET /health on its socket, read as the gate's \
user, then posts the public Hub CA and the owner's certificate to the platform and takes the callback token out of \
first-boot.json"
        plan "run: python3 -I $tree/cloud_lockdown.py scrub, which removes cloud-init's copies of the user data once \
first-boot.json holds no callback token"
        return 0
    fi
    python3 "$tree/hubsetup.py" cloud-first-boot --hub-user "$HUB_USER" </dev/null \
        || stop "the platform was not told that this cloud hub runs: the line above says why. The first boot runs the \
line again."
    python3 -I "$tree/cloud_lockdown.py" scrub </dev/null \
        || stop "cloud-init's copies of this hub's first boot could not be removed: the line above says why. The first \
boot runs the line again."
}

hub_server() {  # only where the owner chose one server for all (FLEET_HUB_SERVER=shared): this server's own server
                # service, after the hub has answered, so that its records are there for the SHA-256 of the service's
                # key. The service installs each agent that the owner adds on this server, as a joined server's does:
                # under the agent's own OS user, through the root helper that the step agent_helper put in place.
    # A hub that is there keeps its rule: one that was installed without the word gets no server service and no
    # step, and the install goes on (hub_word). A cloud hub runs no agent.
    [ "${cloud:-no}" = no ] || return 0
    hub_word || return 0
    server_kit="$home/fleet-server"
    heading "the server service of this server: it installs the agents that you add here"
    if [ "$check" = yes ]; then
        plan "clone $bare, the hub's own repository on this machine, on the configuration ref into $server_kit, the \
service's own checkout, with git://$address/$repo_name.git as its origin: the service brings it up to date by itself, \
and the hub's checkout stays the hub's to move"
        plan "run: python3 $server_kit/hubsetup.py hub-server --team $kit/team.json --repo \
git://$address/$repo_name.git, as $HUB_USER: make the service's key (mode 600, in that user's ~/.fleet), put its \
SHA-256 in the hub's records, and write and start fleet-server.service"
        plan "run no join with a join code: the hub refuses a join from its own address"
        return 0
    fi
    if [ -d "$server_kit/.git" ]; then
        take "$server_kit" as_user || say "  $server_kit could not update; it stays as it is"
    else
        # From the hub's own repository on this machine, never over git://, which proves no server and gives only the
        # code from the hub's last step of the keyed configuration ref (route 2). Then origin is the git:// address,
        # which the service fetches from as on a joined server, as hubsetup.py one_server makes it (MUST 3 of the
        # read "F1 P8" of the area "Vault, keys and access").
        fleet_clone "$bare" "$server_kit" as_user \
            || stop "The checkout of the server service could not be cloned from $bare as a tree of the fleet. Run \
the line again; if it stops here again, read: runuser -u $HUB_USER -- git -C $bare log -1 config"
        as_user git -C "$server_kit" remote set-url origin "git://$address/$repo_name.git" </dev/null \
            || stop "The checkout of the server service could not take git://$address/$repo_name.git as its origin. \
Run: runuser -u $HUB_USER -- git -C $server_kit remote set-url origin git://$address/$repo_name.git, then run the line \
again."
    fi
    as_user python3 "$server_kit/hubsetup.py" hub-server --team "$kit/team.json" \
        --repo "git://$address/$repo_name.git" </dev/null \
        || stop "the server service of this server could not be made: the line above says why. Run the line again."
}

verify_step() {  # the last step: the one health check of the whole product (PRODUCT.md 4.1), in its readable form
    heading "verify: is this machine of the fleet healthy?"
    if [ "${cloud:-no}" = yes ]; then
        # A cloud hub's first boot ends at the platform's callback, which the step before made: a check that fails
        # here would run the whole line again, and the owner's app reads the hub's checks itself.
        if [ "$check" = yes ]; then
            plan "run no verify here: the platform's callback ends a cloud hub's first boot, and the owner's app reads \
the hub's checks (fleet.py verify)"
        else
            say "  the platform knows that this cloud hub runs; the owner's app reads its checks"
        fi
        return 0
    fi
    if [ "$caller_verifies" = yes ]; then
        if [ "$check" = yes ]; then
            plan "leave verify to the app that started this install: it runs python3 $kit/fleet.py verify next"
        else
            say "  the app that started this install reads this machine's checks next: READY for them"
        fi
        return 0
    fi
    if [ "$check" = yes ]; then
        plan "run: python3 $kit/fleet.py verify, and print the line of every check it answers"
        plan "end with a failure when a check failed, so the agent or the app that ran this line knows"
        return 0
    fi
    say "  reading this machine's own checks; selftest.py takes about a minute"
    if as_user python3 "$kit/fleet.py" verify; then
        say "  this machine of the fleet is healthy"
    else
        ready=no
        say "  this hub is NOT ready: the lines above name each check that failed and the fix it carries"
    fi
}

done_text() {
    printf '\n'
    if [ "${cloud:-no}" = yes ]; then
        if [ "$check" = yes ]; then
            say "then this cloud hub would be installed, and the platform told that it runs."
        else
            say "this cloud hub is installed, and the platform has its certificates: the owner's devices reach it at \
https://$cloud_name, through its gate."
        fi
        return 0
    fi
    if [ "$check" = yes ]; then
        say "then the hub would be installed, and its address would be the line to paste in Founderizer:"
    elif [ "$ready" = no ]; then
        say "the hub is installed, and verify says it is not healthy yet. Its address, to paste in Founderizer:"
    elif [ "$caller_verifies" = yes ]; then
        say "the hub is installed, and the app that started this install checks it next. Its address:"
    else
        say "the hub is installed and verify says READY. Paste this address in Founderizer:"
    fi
    printf '\n    http://%s:%s\n\n' "$address" "$port"
    say "what is left, and only you can do it, all of it in Founderizer:"
    if [ "$manager_later" = yes ]; then
        printf '%s\n' \
            "  1. Set up your manager on its page: a server of its own first (a VPS that joins with one line, or a" \
            "     Mac), then its AI provider, then sign in to your own account of that provider. The app gives you a" \
            "     link, you authenticate in your own browser, and you paste the code it gives you back into the app." \
            "     The sign-in happens on the manager's server, and nothing of it is stored by Founderizer." \
            "     Nobody can do this for you, and the same button signs you in again when the login expires." \
            "  2. Add your agents: the + at the top of the sidebar, Add agent. Each one is set up the same way," \
            "     on its own server." \
            ""
    else
        agent_place="on its own server."
        [ "$hub_shared" = no ] || agent_place="on this server or on a server of its own."
        printf '%s\n' \
            "  1. Sign in to your own $runtime account: Settings, Servers, this server, Sign in." \
            "     The app gives you a link, you authenticate in your own browser, and you paste the code it gives you" \
            "     back into the app. The sign-in happens on this server, and nothing of it is stored by Founderizer." \
            "     Nobody can do this for you, and the same button signs you in again when the login expires." \
            "  2. Add your agents: the + at the top of the sidebar, Add agent. Each one is signed in the same way," \
            "     $agent_place" \
            ""
    fi
}

main() {
    install_lock
    preflight
    packages
    hub_user
    cloud_prepare
    network
    firewall
    repository
    first_team
    agent_helper
    agent_users
    vault_broker
    services
    agents
    checks
    fleet_identity
    cloud_finish
    hub_server
    updates
    harden
    tcp_window
    verify_step
    done_text
    [ "$check" = no ] || say "check only: nothing on this machine changed."
    [ "$ready" = yes ] || exit 1
}

# The whole script is read before main runs: the command that reads the auth key on standard input cannot take the
# rest of the script.
main
