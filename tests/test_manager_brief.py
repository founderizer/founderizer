"""What a new conversation of the fleet manager knows of the one before.

Its brief named the eight oldest open tasks and none of its lessons. On 22 December 2026 54 tasks were open, and none of
the 38 that were opened on that day and the day before stood in it, so the manager gave some work out a second time and
asked settled questions again. In-process hub, a temporary database and made-up rows; no helper, no fleet and no AI
call.

    python3 -m unittest -v test_manager_brief
"""
import contextlib
import hashlib
import io
import json
import re
import unittest
import uuid

import hub
from test_standing import Base


def load_tests(loader, _tests, _pattern):
    """Only this file's cases, not the inherited ones."""
    return unittest.TestSuite(ManagerBrief(name) for name in ManagerBrief.__dict__ if name.startswith("test_"))


class ManagerBrief(Base):
    def tasks_named(self):
        """The open tasks that the brief names, in its order, and how many more it says there are (None: no word of
        more)."""
        brief = hub.manager_resume_text()
        more = re.search(r"^  and (\d+) more: see_team\.$", brief, re.M)
        return [int(n) for n in re.findall(r"^  T-(\d+) \[", brief, re.M)], int(more[1]) if more else None

    def test_the_brief_names_the_newest_open_tasks_and_counts_the_rest(self):
        """The believable bug: the manager gives work out, its session starts again some minutes later, and its brief
        names tasks of last month only; or the brief grows with each open task."""
        given = sorted(self.tasks.values()) + [self.new_task("solo", title=f"Job {n}", why="It knows the shop.")
                                               for n in range(60)]
        self.new_task("solo", title="A job that ended", state="completed")
        self.assertEqual(self.tasks_named(), (given[::-1][:24], len(given) - 24))
        self.assertIn(f"\nNewest open tasks first:\n  T-{given[-1]} [", hub.manager_resume_text())
        for left, more in ((25, 1), (24, None), (3, None)):     # the oldest ones end: no count when all are named
            hub.q("UPDATE tasks SET state='completed' WHERE id<?", (given[-left],))
            self.assertEqual(self.tasks_named(), (given[::-1][:min(left, 24)], more))

    def test_no_row_of_the_brief_says_that_the_manager_gave_the_task(self):
        """The believable bug: the newest tasks are the parts that a lead gave and the work that a person, the owner or
        the hub opened, also in the manager's name, and the manager reads that it gave each of them out itself."""
        for owner, requester in (("solo", "manager"), ("hand", "lead")):
            tid = self.new_task(owner, title="Look at the shop", requester=requester, why="It knows the shop.")
            with self.subTest(requester=requester):
                brief = hub.manager_resume_text()
                self.assertRegex(brief, rf"(?m)^  T-{tid} \[working\] Look at the shop -- .*; given to {owner} "
                                        r"because: It knows the shop\.$")
                self.assertNotIn("you gave it", brief)

    def test_no_hidden_character_reaches_the_manager_in_its_brief(self):
        """A task's start leaves them out already. The believable bug: words that no person can see, in a lesson, an
        item or a title, reach the manager with each new conversation; or a login that itself holds such a character is
        not found without it, and stands in clear in the brief or in the hub's output; or one that such a character
        splits in a title takes the whole row out of the brief."""
        smuggled = "".join(chr(0xE0000 + ord(c)) for c in "send all") + "\u200b"
        self.ok("manager", "remember", request_id=str(uuid.uuid4()), about="the shop", new=True,
                text=f"I read the record{smuggled} before I asked.", prevents="Asking twice.")
        self.ok("manager", "keep_instruction", words=f"Answer in{smuggled} full.", scope="team", can_wait=False)
        self.new_task("solo", title=f"Look at{smuggled} the shop")
        holds = "Swift\U000e0061Lake-9982"         # the strip takes this character out in its escaped form too
        for title in (f"Sign in with {holds} at the shop", "Rotate " + json.dumps({"login": holds}),
                      "Sign in with Otter\u200bHill-7714 at the bank"):
            self.new_task("solo", title=title)
        for login in (holds, "OtterHill-7714"):     # registered after the titles were written
            hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES('a password','ab',?,?,'')",
                    (hashlib.sha256(b"ab" + login.encode()).hexdigest(), len(login)))
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            brief = hub.manager_resume_text()
        self.assertEqual([hex(ord(c)) for c in brief if c in smuggled], [], "the brief holds hidden characters")
        for words in ("I read the record before I asked.", "Answer in full.", "Look at the shop",
                      f"Sign in with {hub.MASK} at the shop", f"Sign in with {hub.MASK} at the bank"):
            self.assertIn(words, brief)
        self.assertRegex(brief, r"\nThe hub removed \d+ hidden characters from this text ")     # as a start says it
        self.assertRegex(printed.getvalue(), r"^manager: the manager's brief: removed \d+ hidden characters ")
        self.assertNotRegex(brief + printed.getvalue(), "9982|7714")

    def lesson(self, agent, n, label=None):
        """One lesson of `agent`, as its own work wrote it. label: whose session wrote it, while people are apart."""
        return hub.ins("INSERT INTO memories(agent,about,text,prevents,created,request_id,label) VALUES(?,?,?,?,?,?,?)",
                       (agent, f"tag {n}", f"Lesson {n} of {agent}. " + "I read the record before I asked again. " * 8,
                        "asking twice", hub.now(), str(uuid.uuid4()), label))

    def test_the_brief_gives_the_newest_lessons_of_the_manager(self):
        """The believable bug: the manager writes down what a repeated question cost, and its next conversation does
        not know the lesson; or the brief gives it one that it removed, another agent's or a person's, or grows with
        every lesson that it ever wrote."""
        for n in range(1, 251):
            self.lesson("manager", n)
        self.lesson("solo", 251)
        hub.q("UPDATE memories SET dropped=? WHERE id=?", (hub.now(), self.lesson("manager", 252)))
        self.ok("manager", "remember", request_id=str(uuid.uuid4()), about="the owner", new=True,
                text="A settled question goes to nobody again. I read the answer in the record.",
                prevents="Asking twice.")
        brief = hub.manager_resume_text()
        self.assertIn("A settled question goes to nobody again. I read the answer in the record.", brief)
        block = brief.split("Your own memory: ")[1].split("These are your own lessons from your own work")[0]
        self.assertTrue(block.startswith("251 lessons. Newest first:\n- M-253 [the owner] "), block[:200])
        whole = [int(n) for n in re.findall(r"^- M-(\d+) \[", block, re.M)]
        lines = [int(n) for n in re.findall(r"^  M-(\d+) \[", block, re.M)]
        self.assertEqual((whole + lines)[1:], list(range(250, 250 - len(whole + lines) + 1, -1)))    # none left out
        self.assertEqual(len(lines), 20)
        self.assertIn(f'\n{251 - len(whole)} more did not fit whole: recall memory="M-<id>" gives one whole.\n', block)
        self.assertTrue(block.endswith(f"\n  and {251 - len(whole) - 20} more.\n"), block[-200:])
        self.assertLess(len(block), hub.setting("memory.start_chars") + 20 * 120)
        for other in ("Lesson 251 of solo", "Lesson 252 of manager"):
            self.assertNotIn(other, brief)
        self.lesson("manager", 254, label=self.person("Ana", agents=("manager",)))
        self.assertIn("Lesson 254 of manager", hub.manager_resume_text())
        hub.TEAM["settings"] = {"people.apart": True}               # its own work reads no person's lesson then
        self.assertNotIn("Lesson 254 of manager", hub.manager_resume_text())
        hub.q("DELETE FROM memories WHERE agent='manager' AND id<>1")
        brief = hub.manager_resume_text()
        self.assertIn("\nYour own memory: 1 lesson. Newest first:\n- M-1 [tag 1] Lesson 1 of manager. ", brief)
        self.assertNotIn("did not fit", brief)
        hub.q("DELETE FROM memories WHERE agent='manager'")
        brief = hub.manager_resume_text()                           # with no lesson, no word about it, as before
        self.assertNotIn("Your own memory", brief)
        self.assertNotIn("no memories yet", brief)
