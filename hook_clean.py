"""Clean a Claude PostToolUse result before the next model turn. PostToolUseFailure
cannot replace the output. Stop the turn when its error contains hidden text or
when the filter cannot check the input. The command in fleet.clean_hook also
stops the turn if this program cannot start."""
import json
import sys

import hidden

SAID = ("Fleet removed {n} hidden character{s} from this tool output (tag characters: {tags}). The source still holds "
        "them: a file on disk keeps them, so an Edit whose old text comes from this output can fail to match.")
STOP = {"continue": False, "stopReason": hidden.WITHHELD}
MAX_INPUT = 8 * 1024 * 1024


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
    if not count[0]:
        return None
    if event == "PostToolUseFailure":
        return STOP
    return {"hookSpecificOutput": {
        "hookEventName": event, "updatedToolOutput": out,
        "additionalContext": SAID.format(n=count[0], s="" if count[0] == 1 else "s", tags=count[1])}}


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
