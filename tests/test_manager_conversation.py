"""The manager keeps its conversation when that has doubled.

The helper gave the manager a new conversation each time a message found its context past the growth factor of the
session reuse rule: 143, 100 and 153 times on 20, 21 and 22 December 2026, each time on a warm cache. The new session
got the hub's brief and knew nothing of what the manager had asked, given out and decided some minutes before. Each
case here is one new message for a session between two turns, through the helper's own signal, with a conversation file
as the session's program writes it, a runner's real state and inbox, and stand-in tmux answers: no session, no hub and
no AI call."""
import datetime
import json
import os
import re
import subprocess
import time
import unittest
from unittest.mock import patch

import fleet
import runner_io
from leftovers import scratch_home

SESSION = "11111111-2222-4333-8444-555555555555"
MINE, OTHER = "anthropic:" + "a" * 32, "anthropic:" + "b" * 32      # two accounts, as usage.account_key names them
STARTS = {"claude": "env CLAUDE_CODE_AUTO_COMPACT_WINDOW=200000 claude --model large",
          "codex": "env X=1 codex -m large", "grok": "python3 /srv/acp_runner.py --runtime grok --model large"}


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real home folder


def recorded(runtime, first, now, idle):
    """The records of a conversation whose first model call read `first` tokens and whose last one, `idle` seconds
    ago, read `now`, where the helper finds them for each runtime."""
    home, last = os.path.expanduser("~"), time.time() - idle
    calls = [(datetime.datetime.fromtimestamp(at, datetime.timezone.utc).isoformat().replace("+00:00", "Z"), tokens)
             for at, tokens in ((last - 60, first), (last, now))]
    if runtime == "claude":
        folder = os.path.join(home, ".claude", "projects",
                              re.sub(r"[^A-Za-z0-9-]", "-", os.path.realpath(fleet.KIT)))
        name, rows = f"{SESSION}.jsonl", [{"type": "assistant", "timestamp": at, "message": {
            "usage": {"input_tokens": 3, "cache_read_input_tokens": tokens - 3}}} for at, tokens in calls]
    elif runtime == "codex":
        folder = os.path.join(home, ".codex", "sessions", "2026", "12", "23")
        name, rows = f"rollout-2026-12-23T08-00-00-{SESSION}.jsonl", [{"timestamp": at, "payload": {
            "type": "token_count", "info": {"last_token_usage": {"input_tokens": tokens}}}} for at, tokens in calls]
    else:
        folder, name = os.path.join(fleet.HOME, "acp"), f"{SESSION}.json"
        rows = [{"context": {"used": now}, "first": [first, 0, 0, 0], "last": last}]
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(row) + "\n" for row in rows))


class ManagerConversation(unittest.TestCase):
    def tell(self, runtime="claude", window="manager", first=55_000, now=112_000, idle=10, account=MINE,
             model="large", team=None, conf=None):
        """What the helper does with one new message for a standing session between two turns: None when it tells the
        session, whose conversation goes on, else its words for the new conversation that it starts instead. conf: more
        of the agent's entry in team.json."""
        recorded(runtime, first, now, idle)
        helper = fleet.Helper("alpha", dict({"role": "manager" if window == "manager" else "worker", "model": model,
                                             "runtime": runtime, "machine": "box", "can": ["shell"]}, **(conf or {})))
        folder, closed, said = fleet.runner_folder("alpha", window), [], []
        runner_io.reset(folder)
        runner_io.State(folder, runtime).set(state="idle")
        shown = {"#{window_id}": "@1", "#{pane_start_command}": STARTS[runtime],
                 "#{@fleet_session}\t#{@fleet_account}\t#{pane_start_command}":
                     f"{SESSION}\t{MINE}\t{STARTS[runtime]}"}

        def tmux(*args, **_more):
            if args[0] == "kill-window":
                closed.append(args[-1])
            return subprocess.CompletedProcess(args, 0, shown.get(args[-1], "") + "\n", "")
        with patch("fleet.tmux", side_effect=tmux), patch("fleet.account_now", return_value=account), \
                patch("fleet.checkout_team", return_value=team or {}), \
                patch("fleet.load_chat_record", return_value={"generation": "g", "session": SESSION}), \
                patch.object(helper, "look", return_value=[window]), \
                patch.object(helper, "outdated", return_value=False), \
                patch.object(helper, "say", side_effect=said.append):
            helper.signal(window, [7])
        if not closed:
            self.assertEqual(len(runner_io.waiting(folder)), 1, said)       # the session has the helper's line
            return None
        self.assertEqual((closed, runner_io.waiting(folder)), ([f"=fleet-alpha:={window}"], []))
        self.assertTrue(helper.manager_fresh if window == "manager" else helper.chat_fresh)
        return " ".join(said)

    def test_a_manager_whose_context_has_doubled_keeps_its_conversation(self):
        for runtime in ("claude", "codex"):
            for now in (112_000, 159_000):          # past twice its start, and close to its compaction
                with self.subTest(runtime=runtime, now=now):
                    self.assertIsNone(self.tell(runtime, now=now), "the manager lost its conversation")

    def test_every_other_reason_still_gives_the_manager_a_new_conversation(self):
        """The believable bug: the rule is switched off for the manager, and not only its growth factor."""
        self.assertIsNone(self.tell(), "none of the reasons below holds yet")
        # the owner's own compaction point, nearer than the one that the release gives
        nearer = {"runtime_facts": {name: {"compact_tokens": 130_000} for name in ("claude", "codex")}}
        for case, why in ((dict(idle=7200), "its cache is cold after 120 quiet minutes"),
                          (dict(account=OTHER), "it started on another account"),
                          (dict(model="small"), "it runs another runtime, model or effort"),
                          (dict(now=161_000), "its 161K tokens leave no room before its compaction at 200K"),
                          (dict(team=nearer), "its 112K tokens leave no room before its compaction at 130K")):
            for runtime in ("claude", "codex"):
                with self.subTest(runtime=runtime, **case):
                    self.assertIn(why, self.tell(runtime, **case) or "it was told")

    def test_the_growth_factor_stays_where_something_else_gives_the_talk_back_or_nothing_else_bounds_it(self):
        """An owner chat starts again with the hub's recap of its messages. A manager on a runtime whose compaction
        point the facts do not name has no other reason that bounds its context; when the owner names that point, it
        keeps its conversation as every other manager does. Nor is the runtime's point true for a model on the machine
        itself or on the owner's own server. The owner's own values of the rule hold as before."""
        grew = "its context grew from 55K to 112K tokens since its start"
        for runtime in ("claude", "codex", "grok"):
            with self.subTest(runtime=runtime, window="owner-chat"):
                self.assertIn(grew, self.tell(runtime, "owner-chat") or "it was told")
        self.assertIn(grew, self.tell("grok") or "it was told")
        for conf in ({"start": "codex --oss --local-provider ollama {prompt}"}, {"account": "shelf"}):
            with self.subTest(**conf):
                self.assertIn(grew, self.tell("codex", conf=conf, team={"accounts": {"shelf": {"kind": "server"}}}) or
                              "it was told")
        named = {"runtime_facts": {"grok": {"compact_tokens": 200_000}}}
        self.assertIsNone(self.tell("grok", team=named), "the manager lost its conversation")
        larger, off = ({"settings": {"session_reuse": value}} for value in ({"growth": 3}, {"on": False}))
        self.assertIsNone(self.tell(window="owner-chat", team=larger), "the chat lost its conversation")
        self.assertIsNone(self.tell(idle=7200, team=off), "the manager lost its conversation")


if __name__ == "__main__":
    unittest.main()
