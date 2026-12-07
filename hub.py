#!/usr/bin/env python3
"""`python3 hub.py`: the hub's start by this file's path, which runs the hub package hub/ as `python3 -m hub` does.

The hub's code is the package hub/ (R16), and its service runs `python3 -m hub`. This file is for a start by the
path: a systemd unit that an earlier release wrote, or one with a drop-in, a link or a text of the owner's, that the
hub does not move (unit_follows_code), and a hub from before the package that restarts in place onto this release
(exec_again repeats its own command line). Without it, such a start finds no file, and systemd tries again for ever.

`import hub` and `python3 -m hub` never load this file: Python takes a package before a module of the same name.
The line below is the mark that a hub from before the package reads in hub.py (its code_keeps_port), so that it
restarts in place onto this release, with its port open; the package holds the same line (hub/releases_sync.py).
"""
# LISTEN_FD = "FLEET_HUB_LISTEN_FD"
import runpy

if __name__ == "__main__":
    runpy.run_module("hub", run_name="__main__", alter_sys=True)   # hub/__main__.py: sys.exit(main())
