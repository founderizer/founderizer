#!/usr/bin/env python3
"""Founderizer hub.

The center of a Founderizer fleet: the fleet's records, the owner's API that the apps read, and
the agents' tools. It needs only Python's standard library and the other files of this repository.

Run it on the always-on machine as a module, as its service does:

    python3 -m hub

It listens on the hub machine's address from team.json ("addresses"). A name is
accepted only from that agent's own machine, and a name whose machine has no
address is refused wherever team.json pins any agent's machine to one. An agent with a
key (owner API 1.12) also sends that key on its helper routes, and its sessions
send their own session credential on their MCP routes; on a machine with several
agents the address alone names nobody. An agent without a key, alone on its address, keeps
the address rule, and owner routes ask for the owner's address and for the key
of the owner's computer (owner API 1.169; the address alone only while that
computer has registered no key). Keys and
credentials do not separate processes of one OS user, so keep the hub on a
private (Tailscale) network.
"""
# **The hub package** (R16 of the architecture plan of 1 December 2026, in place of the one file hub.py and of
# hubpieces.py, which wrote its compiled file in pieces). The hub is one module, `hub`, whose code stands in the parts
# of this folder, each a file of a few thousand lines at most. run_parts runs them in the order of PARTS, each in this
# module's own namespace, as the regions of the one file ran. So a name of any part is hub.<name>: a test's
# patch.object(hub, ...), a write of hub.DB and a read in any part reach the same binding, and each statement runs
# after the same statements as before (a part reads at its load only what the parts before it bound). Python compiles
# each part by itself, with its own path, so tracebacks, inspect and the hub's fault frames name the part's file and
# line, and keeps it in __pycache__ as for any module: no start, release or test compiles the whole hub as one piece
# (about 270 MB for a moment on a server with 1 GB) and no writer of our own makes a compiled file.
#
# - A new part is a file here and its name in PARTS, at the place of the order where its reads at load time find what
#   they read (test_hub_package holds the files and PARTS in step). A part starts with comments: a string there would
#   be the module's docstring.
# - A part imports the modules whose functions it calls, as one file did (so `json.dumps(...)` compiles as it did
#   there); every other name comes from the namespace. A part never imports hub or another part.
# - sys.modules holds a view hub.<part> of each part (PartView): `from hub.tasks import x` gives hub.x, and `import
#   hub.tasks` never runs the file as a module of its own. A part's name is never a name of hub: hub.scrub is the
#   function scrub.
# - The code's folder is CODE_DIR, this package's parent: team.json, rules/, psl/ and the other modules stand there.
# - `python3 -m hub` runs __main__.py, which runs main(), as `python3 -m hub` ran the one file.
import os
import sys

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # the code's folder, the kit
PARTS = (
    "db",
    "auth",
    "ui_features",
    "needs_you",
    "phone_answers",
    "faults",
    "scrub",
    "schema",
    "tasks",
    "task_outputs",
    "jobs",
    "project_dispatch",
    "knowledge_index",
    "cards",
    "vault_sync",
    "chat_apps",
    "people",
    "conversations",
    "kit",
    "page_looks",
    "integrations",
    "page_controls",
    "chat_files",
    "duties",
    "memory",
    "team_changes",
    "standing",
    "backlog",
    "readiness",
    "mcp_server",
    "triggers",
    "sweeps",
    "owner_knowledge",
    "settings",
    "servers",
    "server_keys",
    "github",
    "page_copies",
    "doors",
    "backup_seal",
    "backup_open",
    "releases_sync",
    "connect",
    "ui_routes",
    "ui_team_routes",
    "helper_routes",
    "http_server",
    "seam",
)


class PartView(type(sys)):
    """The module hub.<part> of sys.modules: the file of one part, whose names are all the hub's. A read gives hub's
    name, and a write raises, so a patch of hub.<part>.<name> fails in place of changing nothing (patch hub.<name>)."""

    def __init__(self, name, path):
        super().__init__(f"{__name__}.{name}", f"The part {name} of the hub package; its names are the hub's.")
        vars(self)["__file__"] = path

    def __getattr__(self, attr):
        if attr.startswith("__"):
            raise AttributeError(attr)
        return getattr(sys.modules[__name__], attr)

    def __dir__(self):
        return dir(sys.modules[__name__])

    def __setattr__(self, attr, value):
        raise AttributeError(f"{self.__name__} is a view of the hub: set hub.{attr}")

    def __delattr__(self, attr):
        raise AttributeError(f"{self.__name__} is a view of the hub: delete hub.{attr}")


def run_parts(namespace, folder=None):
    """Runs each part of PARTS in `namespace`, this module's globals, in order: its compiled file from __pycache__,
    as an import reads one (or its source, compiled and kept there), with the part's path as its file name. Then
    sys.modules gets the part's view. A compiled file that Python cannot read back (a write that a full disk cut:
    EOFError or ValueError of marshal) is removed where it can be and the part's source is compiled, where an import
    would fail at every start (main's compiled_checked removes such a file that this process wrote). A part that is
    missing or does not compile stops the import with its file and line, so a release whose schema check imports it
    keeps the fleet where it is."""
    import importlib.machinery
    import importlib.util
    folder = folder or os.path.dirname(os.path.abspath(__file__))
    for name in PARTS:
        path = os.path.join(folder, name + ".py")
        loader = importlib.machinery.SourceFileLoader(f"{__name__}.{name}", path)
        try:
            code = loader.get_code(loader.name)
        except (EOFError, ValueError, TypeError):           # a cut compiled file
            try:
                os.remove(importlib.util.cache_from_source(path))
            except (OSError, ValueError, NotImplementedError):
                pass
            code = loader.source_to_code(loader.get_data(path), path)
        exec(code, namespace)  # noqa: S102 -- a file of this package, in the package's own namespace
        sys.modules.setdefault(loader.name, PartView(name, path))


run_parts(globals())


# **hubsetup from this code's own folder, at the hub's start** (the same finding): a release moves the kit before the
# hub starts again (lifecycle.take), and a first import of hubsetup in that time read the new hubsetup.py beside this
# old hub.py. hubsetup imports this module at its top and reads its names there, so its import stands after the last
# of them. Its `hub` is now this hub that runs: the hub uses only hubsetup's constants and pure functions, never an
# installer step that changes `hub`'s own state (keep_fleet_id swaps hub.DB for its own connection).
import hubsetup  # noqa: E402
