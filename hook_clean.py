"""Clean a Claude PostToolUse result before the next model turn. PostToolUseFailure
cannot replace the output. Stop the turn when its error contains hidden text or
when the filter cannot check the input. The command in fleet.clean_hook also
stops the turn if this program cannot start.

It also says why a command is gone when the system ended it for lack of memory
(KILLED). The runner of a Codex session says the same (screen_runner.py).

And it says how to wait beside the result of a command that held its session in
a fixed sleep (SLEPT)."""
import json
import os
import re
import sys

import hidden

SAID = ("Fleet removed {n} hidden character{s} from this tool output (tag characters: {tags}). The source still holds "
        "them: a file on disk keeps them, so an Edit whose old text comes from this output can fail to match.")
STOP = {"continue": False, "stopReason": hidden.WITHHELD}
MAX_INPUT = 8 * 1024 * 1024
# What a session reads beside the result of a tool call, once the system ended something of it for lack of memory: the
# result shows only a code 137, and that of a test runner only that a worker is gone.
KILLED = ("Fleet: memory ran out, and the system ended one or more processes of this session. This can be why a "
          "command shows code 137 or \"Killed\", why one of its workers is gone, or why a tool does not answer. The "
          "session itself goes on. A command that was ended can have done a part of its work: check that before you "
          "run it again (rule 9). Then make it need less memory at one time: fewer workers, or one part after the "
          "other. If it needs little memory, something else on this server holds the rest: end what this session "
          "started and no longer needs (never by name: other sessions can run as the same user), wait a short time, "
          "and run it once more. If it is ended again, tell your requester.")
# A session reads this beside the result of a command that held it in a fixed sleep (slept). Until the middle of
# December 2026, Claude Code refused a command that began with a long sleep, and said how to wait. Since then it runs
# it, and for the same number of commands, those with a fixed sleep take the sessions of a fleet ten times as many
# hours. So these words come at the sleep itself. They refuse nothing, because some pauses are right.
SLEPT = ("Fleet: this command held your session in a fixed sleep of {n:g} s. A command that you start with "
         "run_in_background wakes you when it ends (one that the shell starts with `&` does not): until then do other "
         "work, or end your turn, and never sleep and look. To wait for anything else, start one such command, with a "
         "timeout, that ends when the thing is done: `until <it succeeded>; do if <it failed>; then exit 1; fi; "
         "sleep 2; done`. For GitHub Actions, or for a time, use set_reminder if you have it. A pause that something "
         "asks for is right as it is.")
# This is in seconds. Shorter sleeps cost little, and many of them are right, as the one for a program that starts.
SLEPT_FROM = 15
# slept looks for this in a command: `do` and `done` where a shell takes them as the parts of a loop (so no name such as
# done=), and each sleep. It parses no shell, so SLEPT can be wrong for a slow command that only names a sleep. No part
# of it repeats over the end of a line, so a long command costs no time.
SLEEPS = re.compile(r"(?:^|[;&\n])[ \t]*(do|done)\b(?![=./-])|\bsleep[ \t]+(\d+(?:\.\d+)?)([smh]?)\b")
UNITS = {"": 1, "s": 1, "m": 60, "h": 3600}
OWN_GROUP, GROUPS = "/proc/self/cgroup", "/sys/fs/cgroup"
SESSION = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")    # as Claude Code names each session in session_id


def killed():
    """(the name of this session's window in systemd, how many of its processes the system ended for lack of memory), by
    the kernel's own count. tmux gives each window a scope since 3.4. (None, 0) where there is none, as on a Mac, and
    where one of these files cannot be read."""
    try:
        with open(OWN_GROUP, encoding="ascii") as f:
            scope = re.search(r"(?m)^0::(/\S*/(tmux-spawn-[^/\s]+\.scope))(?:/|$)", f.read())
        with open(f"{GROUPS}{scope[1]}/memory.events", encoding="ascii") as f:
            return scope[2], int(re.search(r"(?m)^oom_kill (\d+)", f.read())[1])
    except (OSError, TypeError, ValueError):            # TypeError: a file without that line
        return None, 0


def at_mark(window, count, do):
    """`do` the mark that a session read KILLED for `count` processes of `window`: an empty file of this user's runtime
    folder, which the next start of the server clears. **The count is in its name, and nothing opens a file that is
    there**: so no text of it is read, no link to another file is followed or cut, and the system lets one call alone
    make it, without a lock. True when it was done; False too where another user can write in that folder."""
    try:
        folder = os.open(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}",
                         os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            kept = os.fstat(folder)
            if kept.st_uid != os.getuid() or kept.st_mode & 0o022:
                return False
            do(f"fleet-killed-{window}-{count}", folder)
        finally:
            os.close(folder)
    except OSError:
        return False
    return True


def mark(window, count):
    """True for the one call that makes the mark. False for each other one, and where it cannot be made: the hook says
    nothing then, instead of the same at each tool call."""
    return at_mark(window, count, lambda name, folder: os.close(
        os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600, dir_fd=folder)))


def marked(window, count):
    """True when the mark is there."""
    return at_mark(window, count, lambda name, folder: os.stat(name, dir_fd=folder, follow_symlinks=False))


def killed_more():
    """True when the system ended more of this session than its hooks told until now."""
    window, count = killed()
    return count > 0 and mark(window, count)


def slept(data):
    """The seconds of the longest fixed sleep with which a Bash call held its session, or 0. Such a sleep takes
    SLEPT_FROM or more, is outside the body of a loop, and is no longer than the call took. The last leaves out most
    sleeps in the background, and most of those that a command only writes or names. One on another machine counts too
    (`ssh <host> 'sleep 60; ...'`).

    A subagent (agent_id) reads nothing. When its turn ends while its parent waits for it, Claude Code ends what it runs
    in the background, so SLEPT would be wrong for it."""
    given, took = data.get("tool_input"), data.get("duration_ms")
    command = given.get("command") if isinstance(given, dict) else None
    if data["tool_name"] != "Bash" or data.get("agent_id") or not isinstance(command, str) \
            or not isinstance(took, (int, float)):
        return 0
    loops = longest = 0
    for part in SLEEPS.finditer(command):
        if part[1]:
            loops = max(0, loops + (1 if part[1] == "do" else -1))
        elif not loops:
            seconds = float(part[2]) * UNITS[part[3]]
            if max(longest, SLEPT_FROM) <= seconds <= took / 1000:
                longest = seconds
    return longest


def answer(data):
    if not isinstance(data, dict) or not isinstance(data.get("tool_name"), str):
        return STOP
    if data["tool_name"].startswith("mcp__fleet__"):
        return None
    event = data.get("hook_event_name")
    if event not in ("PostToolUse", "PostToolUseFailure"):
        return STOP
    field = "error" if event == "PostToolUseFailure" else "tool_response"
    if field not in data or (field == "error" and data[field] is None):
        return STOP
    count = [0, 0]
    out = hidden.clean_value(data[field], count)
    if count[0] and event == "PostToolUseFailure":
        return STOP
    said = [SAID.format(n=count[0], s="" if count[0] == 1 else "s", tags=count[1])] if count[0] else []
    # a test of this program in a session's window has no such name, and must not take the news from that session
    if SESSION.fullmatch(str(data.get("session_id"))) and killed_more():
        said.append(KILLED)
    seconds = slept(data)
    if seconds:
        said.append(SLEPT.format(n=seconds))
    if not said:
        return None
    result = {"hookEventName": event, "additionalContext": "\n".join(said)}
    if count[0]:
        result["updatedToolOutput"] = out
    return {"hookSpecificOutput": result}


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        result = answer(json.loads(raw.decode("utf-8"))) if len(raw) <= MAX_INPUT else STOP
        line = json.dumps(result) if result is not None else ""
    except Exception:
        line = json.dumps(STOP)
    sys.stdout.write(line)


if __name__ == "__main__":
    main()
