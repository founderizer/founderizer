# Rules of the pack backlog

## Backlog

- **What it is.** The planned work of a team, between goals and tasks: each item is a piece of work that is not a task yet, or that tasks work on. Its board is its keeper's. You write your own board and the boards of the team below you; you read those and the items assigned to you. A task is still how work is done: an item opens none.
- **One item for each piece of work.** Read `backlog_list` before you add one, and change an item in place with `backlog_save` and its `id`. Give `base_revision` from `backlog_get` when others can write the same board.
- **States.** queued waits, and is ready when nothing blocks it; active has an open task that works on it (`worked_by`); parked waits on purpose; done, dropped and do_not_build are closed, and the last two need `decision_reason` in one line. Only the manager sets or reopens do_not_build, and only for that state `scope` fleet, which every agent of the pack reads as a no.
- **Links** say why: blocked_by an item, task, question or case; `worked_by` a task; serves a goal (the manager's); governed_by a standing item; `ref` a file, a knowledge file or another record. A blocker that failed or went is shown, never cleared.
- **Attention.** `backlog_list(view='attention')` gives what needs you: a task that ended or failed, a broken blocker, a date due or past, an agent gone. Act on it, then clear its notices with `ack_notices`. The manager gets one quiet message when there is something new.
- **Hand over** an item with `keeper`: to your team, or up your line, where it lands and is no longer yours to read.
- **Only the work's own words.** Titles, summaries and done-when lines are short internal notes: no customer's message, name, email, address or other personal data, no ticket text, and never a password or key. Name a record by its ref (T-7, C-3, a customer system's link) instead of copying it.
