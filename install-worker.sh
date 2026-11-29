#!/bin/sh
# Bootstrap a registered worker from the private shared repository, or this checkout.
set -eu
fleet_source=""
fleet_agent=""
fleet_directory=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --repo) fleet_source="$2"; shift 2 ;;
        --agent) fleet_agent="$2"; shift 2 ;;
        --directory) fleet_directory="$2"; shift 2 ;;
        *) printf '%s\n' 'Usage: install-worker.sh --agent NAME [--repo PRIVATE_REPO --directory PATH]'; exit 1 ;;
    esac
done
[ -n "$fleet_agent" ] || { printf '%s\n' 'Pass --agent with the worker name registered on the hub.'; exit 1; }
command -v git >/dev/null || { printf '%s\n' 'Install git first.'; exit 1; }
command -v python3 >/dev/null || { printf '%s\n' 'Install Python 3.10 or later first.'; exit 1; }
if [ -n "$fleet_source" ]; then
    [ -n "$fleet_directory" ] || fleet_directory="$HOME/fleet-worker-$fleet_agent"
    [ ! -e "$fleet_directory" ] || { printf '%s\n' 'Target directory already exists. Update it with worker_install.py.'; exit 1; }
    # On the configuration ref, as join.sh clones a machine's checkout; with no ref named only from a repository that
    # has no configuration ref; and kept only as a tree of the fleet (lifecycle.py and team.json): from the hub's last
    # step of its keyed configuration ref, its git:// address gives only the code, with a placeholder team.json.
    if ! git clone -q -o origin -b config -- "$fleet_source" "$fleet_directory"; then
        git clone -q -o origin -- "$fleet_source" "$fleet_directory"
        if git -C "$fleet_directory" rev-parse -q --verify refs/remotes/origin/config >/dev/null; then
            rm -rf -- "$fleet_directory"
            printf '%s\n' 'The repository has a configuration ref that could not be cloned. Try again.'
            exit 1
        fi
    fi
    if ! git -C "$fleet_directory" cat-file -e HEAD:lifecycle.py 2>/dev/null \
            || ! git -C "$fleet_directory" cat-file -e HEAD:team.json 2>/dev/null; then
        rm -rf -- "$fleet_directory"
        printf '%s\n' 'The repository gave no tree of the fleet. Use the join line from the Founderizer app.'
        exit 1
    fi
else
    fleet_directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
fi
exec python3 "$fleet_directory/worker_install.py" --agent "$fleet_agent" --start
