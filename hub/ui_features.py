# hub/ui_features.py, a part of the hub package: hub/__init__.py runs the parts in the order of PARTS, each in the
# one namespace of `hub`, so a name of any part is hub.<name> (`import hub`, never this file). It holds UI_FEATURES,
# the owner features that this hub serves, by name: a list of data alone, in a file of its own beside hub/auth.py,
# so that a lane that adds its feature name changes no file of .github/CODEOWNERS. It runs after hub/db.py, whose
# HUB_MOVE_HELD it reads, and no part reads UI_FEATURES at its load (vault_sync.ui_features reads it at a call).


UI_FEATURES = ["direct_chat", "corrections", "thread_events", "task_controls", "limit_holds",
               # owner API 1.324: outcomes[].checker says who checks each unknown outcome; an app reads it only
               # from a hub that serves this name, so that a hub that went back to an older release, which still
               # sends the column and gives no check to anyone, keeps the apps' own rule (OUTCOME_CHECKS)
               "outcome_checks",
               "liveness", "live_desktop", "machines", "goals", "profiles", "goal_tokens",
               "task_steering", "health", "reporting_lines", "leads", "browser_desktop",
               "machine_check", "file_changes", "subagents", "vault_isolation",
               "triggers", "trigger_checks", "agent_setup", "wakeups",
               "screen_model", "agent_auth", "vault_access", "runtime_switch", "runtime_switch_multi",
               "account_email", "secrets", "login_create", "login_capture", "api_request",
               "owner_knowledge", "secret_grants", "integrations", "chat_apps", "people", "conversations",
               "agent_messages", "google", "mcp", "mcp_check", "mcp_program", "servers", "responsibilities",
               "kpis",              # lanes/agent-kpis.md: GET /ui/kpis and agents[].kpis of GET /ui/state (1.275)
               # the owner, 15 November 2026 ("Yes, all three", "The hub"): a program server of npm or PyPI that
               # the agent's helper installs, with arguments and plain settings, and POST /ui/mcp/package
               "mcp_packages",
               "mcp_find",          # the same answers: Find a server, POST /ui/mcp/find over the official MCP Registry
               "company_assistant", # Living Company Canvas assistant: GET /ui/company/templates & POST /ui/company/assistant/propose
               "server_prepare",
               "mobile", "attachments", "resource_grants", "machine_signin",
               "signin_renew",      # a Claude sign-in renewed while its agents work: `renew` of POST
                                    # /ui/machines/<agent>/signin, `via` of its code, and needs[].renew
               "signin_renew_button",   # its button in the owner's app, a word of its own: hubs that name signin_renew
                                    # went out before a renewal was tried with a real sign-in, so an app draws the
                                    # button only at a hub that names this one
               # owner API 1.328: the manager gives each resource that the fleet holds by default (resource_standing),
               # and GET /ui/vault's standing.due names the pool statements that the owner's app signs for it
               "pool_default",
               "knowledge_key",     # owner API 1.335: POST /ui/knowledge refuses a key (knowledge_key) and takes key_kept
               "knowledge_hierarchy",  # Wave 2B: visibility/anchors/customer_visible on owner knowledge + POST /ui/knowledge/access
               "steer_files",       # the owner, 19 November 2026 ("Yes, build it" to the pictures of the file "+" on a
                                    # task's guidance box): POST /ui/tasks/<id>/steer takes `attachments` (owner API
                                    # 1.223), and each task of GET /ui/state says from_conversation (UI-API.md 1.231)
               "office_files",      # the owner, 20 November 2026 ("Yes, fix both"): POST /ui/attachments takes Word,
                                    # Excel and PowerPoint files too (ATTACH_OFFICE, owner API 1.251)
               "text_files",        # the owner, 26 November 2026 ("we need to improve this UI"): POST /ui/attachments
                                    # takes a text file of any name under that name, and a file that the owner
                                    # did not send has a name that runs nothing (owner API 1.361)
               "zip_files",         # owner API 1.399: the search for logins reads each file of a ZIP, so an app sends a
                                    # file that passes no check of its type, and is no UTF-8 text, in a ZIP of its own
                                    # to this hub only
               "drive_folders",     # the owner, 20 November 2026 ("Yes, as drawn"): Drive access to some folders only
                                    # (POST /ui/team/google with folder, a Drive resource's folders; owner API 1.255)
               "mobile_ended",      # owner API 1.166: GET /ui/mobile/ended and the ended_mark of GET /ui/mobile
               "older_tasks",       # owner API 1.254: GET /ui/state takes tasks=window, and GET /ui/tasks/older has
                                    # the ended tasks that the window leaves out. A reader goes by `older_tasks` of
                                    # the answer, not by this name: a hub whose marks are not in place (older_schema)
                                    # gives the whole state to a reader that asks for the window
               "older_rows",        # owner API 1.258: GET /ui/state takes rest=window, and GET /ui/older has the
                                    # Needs-you items, reports and messages that it leaves out; a reader goes by
                                    # `older_rows` of the answer, as by `older_tasks`
               "ended_asks",        # owner API 1.258: GET /ui/mobile/ended takes chat and from: the ended heads of
                                    # what the owner asked for in one chat, from a time on
               "ended_blocks",      # owner API 1.270: GET /ui/mobile/ended takes window, blocks and block: the heads
                                    # of the newest ids, and the older ones in blocks with marks (ended_read); a
                                    # reader goes by `older` of the window's answer, as by `older_tasks`
               "releases", "entitlement",
               "release_control_hold",      # owner API 1.437: POST /ui/releases/control-hold, the owner's release
                                            # control hold, which the hub sends to its control signer where one runs
               "teams_claim",       # teams-design-1-shop-and-licence.md 3.11 (H1 step 3): POST /ui/teams/claim takes
                                    # the key of a purchase of Founderizer for Teams, and the hub trades it itself
               "agent_signin", "github_app", "need_options", "restore",
               "manager_start", "agent_notes", "edit_in_place", "machine_access", "push",
               "attachment_knowledge", "asking_and_waiting", "account_limits", "secret_requests",
               "signed_grants", "agent_rename", "agent_memory", "live_changes",
               "memory_undo",       # the owner, 20 November 2026 ("ok as advised" to the design "An agent keeps its
                                    # own rules", slice 3): POST /ui/notes/<agent>/restore and POST
                                    # /ui/memory/<agent>/<id>/forget (owner API 1.277)
               "memory_paging",     # the owner's brief "Agent Memory Hygiene", 21 December 2026: opt-in pages of
                                    # GET /ui/notes/<agent> and GET /ui/memory/<agent> (api/changes/memory_paging.md)
               "kept_pins",         # GET /ui/vault names when each machine's kept pin was signed (kept_pin_at)
               "settings", "standing", "history", "costs",
               "costs_by",          # owner API 1.260: GET /ui/costs by= gives the tokens by day, agent, model, kind
                                    # or machine (token_slots)
               "costs_by_task",     # GET /ui/costs by= also accepts task (task id, or null for chat/standing sessions)
               "costs_by_hour",     # GET /ui/costs by= also accepts hour (YYYY-MM-DDTHH:00 in the fleet's time zone)
               "server_names",      # the owner, 30 October 2026: a server's name is its name in Tailscale
               "os_updates_gate",   # Wave 1D: two-state+running security.os_updates ({state, at}) patch gate reading
               "mac_setup",         # the owner, 31 October 2026: one sitting at a new Mac
               "agent_move",        # DevOps plan C7, 2 November 2026: an agent moves to an empty server
               "agent_move_beside", # one OS user for each agent, 10 November 2026: a move also goes to the other
                                    # kind, and to a Linux server with agents, each as its own user (UI-API.md 1.192)
               "agent_move_targets",    # F1 of the owner's feedback, 22 November 2026 ("The Server row becomes a
                                        # menu"): GET /ui/team/agents/<agent>/move, where an agent can move
               *([] if HUB_MOVE_HELD else ["agent_move_share_hub"]),
                                        # the same feedback ("Yes, with that one confirmation"): a move onto the own
                                        # server of a hub that takes no agents, with share_hub, writes the word too;
                                        # held with F1 P8 (HUB_MOVE_HELD)
               "server_access",     # DevOps plan C4: Read or Fix on a server, through the door
               "servers_for_apps",  # the owner, 11 November 2026: a server for apps, the door on the hub's server,
                                    # the manager as a holder, /ui/servers "apps" (UI-API.md 1.122)
               "sealed_push",       # the owner, 3 November 2026: a ping says nothing to founderizer.com or Apple
               "device_by_code",    # the owner, 3 November 2026: Add device shows the QR at once, with no fields
               "door_calls",        # DevOps plan 5.4: the owner's signed yes lets one door call through, once
               "door_modes",        # the owner, 11 November 2026 ("Yes, as shown"): the door card's Full access on
                                    # <server>, his signed mode of that server, which the Mac signs
               "door_mode_set",     # the owner, 11 November 2026 ("Yes, as shown", the row "Managed by <agent>"):
                                    # his signed mode of a server, Auto or Full access, with no Needs-you item
                                    # (POST /ui/door/mode), and each server's mode in /ui/servers "apps"
               "door_auto",         # the spec of 16 December 2026, part A: the card "Set <server> back to Auto?"
                                    # (needs[].door_auto), and the door's own time of a mode (mode_door_at)
               "recovery_copy",     # DevOps plan V12: a phone keeps a copy of the recovery code, sealed to its key
               "server_ai_choice",  # the owner, 1 November 2026: "why are we asking for chatgpt AND claude login"
               "manager_server",    # the owner, 4 November 2026: a new fleet's manager gets its server in its setup
               "knowledge_edit",    # the owner, 5 November 2026: the pencil of a knowledge file, whose edit says
                                    # "changed" and stops a page's daily read (knowledge_replace)
               "knowledge_internal_read",
                                    # the owner, 20 November 2026 ("Yes, read-only"): GET /ui/knowledge gives the
                                    # owner's computer an internal file too, which a card's badge opens (UI-API.md
                                    # 1.278)
               "door_setup",        # the owner, 6 November 2026 (DevOps D24): the app keeps the door, no hand step
               "agent_remove",      # the owner, 7 November 2026: "an option to Delete an agent (after confirmation)"
               "repo_picker",       # the owner, 9 November 2026: "ok yes" to the list that gives an agent repositories
               "repo_handoff",      # Local Work Bridge (api/changes/local_work_bridge.md): POST /ui/messages and POST
                                    # /ui/tasks/<id>/steer take repo_ref, tasks carry repo_refs, GET /ui/repo-work
               "handoff_check",     # the same change: the answers of those two routes carry "handoff", where the handed
                                    # commit is on GitHub
               "steer_opener",      # of the AI sessions and connected apps, only the one that opened a task steers it
               "need_talk",         # the owner, 9 November 2026: short Needs-you cards, Details, ticked options
               "knowledge_fts",     # Wave 5C: SQLite FTS5 multilingual (unicode61 remove_diacritics 2) knowledge search
               "frontdesk_gmail",   # Wave 5B: Shell-off thread-scoped Gmail tools + inbound email triggers enabled
               "person_scope",      # the owner, 11 November 2026: "Yes, build it" (All access, or only these)
               "history_messages",  # the owner, 12 November 2026 ("Yes, all four"): "In messages" in the search
                                    # card, from GET /ui/history?mode=messages (UI-API.md 1.128)
               "secret_compare",    # the same yes: "Changed in 1Password" on the import page, from
                                    # GET /ui/secrets/same (UI-API.md 1.129)
               "secrets_import",    # the owner, 13 November 2026, of a 9-minute import: "it needs to be much
                                    # faster!!": POST /ui/secrets/import, all of an import's entries in one commit
               "key_table",         # the owner's "Yes to all four" of 14 November 2026 (C29, C30): POST
                                    # /ui/secrets/add and each entry of /ui/secrets/import take `address`, and a key
                                    # of a well-known service gets its site from the table at its birth
               "key_swap_reading",  # Part B of the changed key swap (the manager's choice C43, 15 November 2026):
                                    # POST /ui/servers/<server>/key-swap-reading, the owner's wish in
                                    # /ui/servers/<server>/key-swap, and the key_swap fields of GET /ui/servers
               "default_models",    # the owner, 9 November 2026: "a default for each [AI provider] somewhere under
                                    # settings, and then each agent can be changed individually"
               "web_hosts",         # the host list of an agent whose Shell box is off (UI-API.md, "the host list")
               "homes",             # the owner, 20 November 2026 ("Yes, slice 0"), the session wall's slice 0:
                                    # POST /server/<name>/homes takes a home reading, GET /ui/homes reads the rows
               "hosts",             # the owner, 17 November 2026 ("Yes, all nine"), step 1 of the outgoing gate:
                                    # POST /server/<name>/egress takes a gate's counts, GET /ui/hosts reads them
               "hub_shared",        # the owner, 14 November 2026 (the slider's first step, "Yes, as shown"): the
                                    # hub's own server takes agents when team.json says "hub": {"shared": true};
                                    # GET /ui/servers has hub_shared, and the door's refusals have `why`
                                    # (UI-API.md 1.168)
               "fleet_shape",       # the owner, 15 November 2026 ("Yes, start it", of the hub work for the name page
                                    # and the slider in a fleet that exists): the fleet keeps the step of the
                                    # slider that the owner chose last, team.json "shape": {"step"}; GET
                                    # /ui/servers has shape, POST /ui/servers/shape writes it (UI-API.md 1.176)
               "hub_shared_later",  # the same yes: POST /ui/servers/shape with the step one gives a hub that
                                    # runs the word hub.shared, and hubsetup.py one-server is its root part
               "manager_rename",    # the same yes: a manager that has no server yet takes a new name
                                    # (POST /ui/team/agents/<agent>/rename, with no job)
               "chat_waits",        # the owner, 13 November 2026 ("Yes, fix it"): the phone's list of chats says
                                    # "Thinking" for every conversation, from agents[].waits_since of GET /ui/mobile
                                    # (UI-API.md 1.142)
               "diagnostics",       # the owner, 14 November 2026, to the pictures C0, E1, E2 and E3: GET
                                    # /ui/diagnostics, the hub's own faults and refused calls (UI-API.md 1.167)
               "owner_key",         # the owner, 14 November 2026 ("it needs to be tested and verified"): the owner's
                                    # computer sends a key with its address, and POST /ui/owner/key registers it
                                    # (UI-API.md 1.169)
               "owner_computer",    # windows-app-plan-v2.md 5.3, H1: the owner's computer says that it is a Mac or a
                                    # PC, and what its app can do, with POST /ui/owner/computer, and owner_computer of
                                    # GET /ui/state and GET /ui/mobile says it back (UI-API.md 1.273)
               "asks",              # the owner, 15 November 2026 ("the thing I asked for", then "Both places"): a
                                    # task names the owner's message that it comes from, tasks[].ask, with that
                                    # message's messages[].asked and a Needs-you item's needs[].ask of GET /ui/state
               "model_accounts",    # the owner, 16 November 2026 ("Yes, start", the coordinator's D35): an agent on
                                    # a key or a model server from the owner's apps, GET /ui/servers model_providers,
                                    # the words and codes of its install, state and refusals (UI-API.md 1.186)
               "need_run",          # the owner, 16 November 2026 ("Yes, as drawn"): Run on the command of a hand
                                    # step, needs[].run_command and run_on, and its answer, POST /ui/needs/<id> ran
                                    # (UI-API.md 1.197)
               "owner_profile",     # the owner, 16 November 2026 ("bots should talk in Spanish", "your profile
                                    # with the user name"): the settings owner.language and owner.name, which the
                                    # owner's Mac sets from its own language and account (UI-API.md 1.200)
               "owner_app_language",    # the owner, 23 November 2026 ("Yes, two values"): the setting
                                    # owner.app_language, the language that the owner's app shows, which the Mac sends;
                                    # the hub's own fixed words on a card take it (UI-API.md 1.323)
               "error_reports",     # the owner, 16 November 2026 ("Yes, as drawn"): the switch of error reports (now
                                    # Settings › Help › Help improve Founderizer, and the first page of the setup),
                                    # GET and POST /ui/error-reports, off until he turns it on
               "jobs",              # the owner, 18 November 2026 ("Yes, build it" to the picture of the Tasks page
                                    # with one card for each job): tasks[].job, the task whose job a task joins,
                                    # tasks[].job_name, the name of a job on its first task, and tasks[].plain, a
                                    # result in plain words, of GET /ui/state
               "ask_follow_ups",    # the owner, 25 November 2026 ("Yes, this" to round 2 of "Your asks"): messages[].ask,
                                    # the first message of the ask that a follow-up goes on with, and `ask` of POST
                                    # /ui/messages, the card that he wrote a message on (UI-API.md 1.360)
               "need_give",         # the owner, 19 November 2026 (his picks of the mockup of a card for access): an
                                    # item that carries its grant, needs[].give, whose first option, Give, makes it
                                    # at his press (UI-API.md, "Give on a card")
               "takeover_linux",    # build plan 04, S6 (D7): Take over for an agent on a Linux server, POST
                                    # /ui/needs/<id>/takeover with the agent's screen port and a one-time password
                                    # (UI-API.md 1.225)
               "code_over_hub_port",    # the owner, 16 November 2026 ("Yes, build it" to the plan install-auto-repair,
                                    # part 2): the fleet's code over the hub's own port, git's smart HTTP protocol at
                                    # /code/<repo>/..., which join.sh takes when port 9418 does not answer (UI-API.md
                                    # 1.205)
               "telegram",          # the owner, 15 November 2026 ("Yes, build it"): Telegram is the third chat app,
                                    # with a person's invite link and its groups and channels (UI-API.md 1.243)
               "company_layout",    # Living Company canvas (5 Dec 2026): GET and POST /ui/company/layout keep agent
                                    # card coordinates in Hub SQLite without team.json commit churn or /ui/state bloat
               "secret_notes",      # the owner, 19 November 2026 ("Build it" to the picture of the key card): the note
                                    # of a secret, `note` and `note_by` of a login of the team, `note` of a request's
                                    # `secret` and of its answer, and of POST /ui/team/logins (UI-API.md 1.249)
               "secret_clarify",    # the same yes ("I prefer Needs clarification"): `clarify` of POST
                                    # /ui/needs/<id>/secret, the owner's words about a key request (UI-API.md 1.249)
               "secret_clarify_phone",      # the owner, 20 November 2026 ("Yes, build it" to the picture of the
                                    # iPhone's key card): the hub takes `clarify` from a phone's key too, and its
                                    # receipt has `created`, as the receipt of an answer has (UI-API.md 1.252)
               "need_marks",        # the owner, 21 November 2026 ("Yes, as drawn" to the marks on an answered
                                    # card): where a pressed team card's plan stands, `team_state` and `team_reason`,
                                    # and the task that an answer lets go on, `task` (UI-API.md 1.280)
               "need_recommended",  # the owner, 20 November 2026 (his pick B of three pictures): an item's
                                    # `recommended`, the answer that the agent recommends (UI-API.md 1.269)
               "need_clarify",      # the owner, 20 November 2026 ("Keep Your answer too" to the picture of the
                                    # card): Needs clarification on every card, POST /ui/needs/<id>/talk keeps the
                                    # item open, and an item's `clarify` and `talk` (UI-API.md 1.272)
               "message_about",     # the owner, 21 November 2026 ("Yes, build it" to the drawing of the feedback
                                    # box): POST /ui/messages takes `about`, the task or the job that a message is
                                    # about, and messages[].about of GET /ui/state names it with its title (UI-API.md
                                    # 1.279)
               "chat_waits_answers",    # the owner, 21 November 2026, after three answers to the manager's cards:
                                    # "shouldn't we show somehow that they are being done?": for the manager,
                                    # turn_ended_after and waits_since count his answers too (chat_waited_kinds), and
                                    # an app waits under such an answer only on a hub that names this (UI-API.md 1.283)
               "need_pictures",     # the owner, 20 November 2026 ("the idea would be that Needs You shows multiple
                                    # options as images too"): this hub reads X-Fleet-Draws, and an item can have
                                    # `pictures`, one for each option (UI-API.md 1.285)
               "need_files",        # the owner's design A of the cards with pictures (B-72): an item can have `files`,
                                    # 1 to 40 pictures or one PDF that stand on no option, for each app that says
                                    # need_files in X-Fleet-Draws (api/changes/need_files.md)
               "need_steps",        # the owner, 28 November 2026 ("B: steps": "For the same question, one card can be
                                    # enough"): an item can have `steps`, two or three questions of one job that the
                                    # owner answers in order on one card, and POST /ui/needs/<id> takes `steps`, while
                                    # each app of the owner's says need_steps in X-Fleet-Draws (UI-API.md 1.404)
               "need_question_fold",  # the owner, 2 December 2026 ("Yes, closed fold inside Details"): an item's
                                    # `asked_questions` carries each asking agent's own words whole, behind a closed
                                    # fold inside Details instead of clipped into `details` (UI-API.md 1.427)
               "need_proposal",     # the owner, 2 December 2026 ("Yes, build it (white only for hub-executed sends)"):
                                    # proposal box (draft email executed by hub, or read-only change diff) behind
                                    # X-Fleet-Draws: need_proposal (UI-API.md 1.432)
               "need_updates",      # the owner, 22 November 2026 ("Yes, as drawn" to the pictures of a card that the
                                    # agent updates after his Needs clarification): an item's `awaits`, `versions` and
                                    # `since`, and a close of the card that answers his message is a reply under it
                                    # (UI-API.md 1.316)
               "need_later",        # the owner, 2 December 2026 ("Yes, build Later and rename Not now to Skip"):
                                    # POST /ui/needs/<id>/later and needs[].later_until (UI-API.md 1.428)
               "agent_tags",        # the owner, 20 November 2026 ("Name a helper", "Yes, as drawn", "Build tags
                                    # now"): POST /ui/messages takes `mentions`, the @ tags of a message, and
                                    # messages[].mentions of GET /ui/state gives them (UI-API.md 1.288)
               "message_hands",     # the owner, 24 November 2026 ("B, go ahead" to an outlined bubble with the AI's
                                    # mark for words that an AI session sent for him): `hand` and `runtime` of each
                                    # owner's message and of each entry of a card's talk (message_hand, UI-API.md 1.332)
               "voice_notes",       # the owner, 25 November 2026 (yes to elements 1 to 5 of the voice page): POST
                                    # /ui/attachments takes audio/mp4, and POST /ui/messages and /ui/needs/<id> take
                                    # `spoken`, which the header of the words says (UI-API.md 1.357)
               "voice_talk",        # the owner, 25 November 2026 (yes to elements 6 to 8 of the voice page): POST
                                    # /ui/messages takes `talk` beside `spoken`, words of a live talk, whose header asks
                                    # for a reply that reads well aloud (UI-API.md 1.348)
               "owner_mcp_briefing",  # Release A Hub reads for briefing, commands, team, needs, tasks, duties,
                                      # triggers, goals and profiles, plus bounded write receipts
               "owner_mcp_queries",   # Owner MCP 100x Release B filters, cursors and packed reads
               "chat_stop_tool",    # owner computer only, while each chat stop has a permanent identifier
               "chat_stop",         # the owner, 21 November 2026 ("Yes, add Stop (Recommended)": "While the agent
                                    # works on your message or your answer, Stop stands where Send stands. A press
                                    # interrupts that turn, as Pause does for a task."): agents[].chat_stop of GET
                                    # /ui/state and GET /ui/mobile, and POST /ui/chats/<agent>/stop (UI-API.md 1.301)
               "message_skills",    # the owner, 21 November 2026 ("Yes, as drawn" to the / list) and 22 November 2026
                                    # ("Yes, as drawn" to the given skill): POST /ui/messages takes `skills`, a skill to
                                    # use and the ZIP of a skill that the owner gives, and messages[].skills of GET
                                    # /ui/state gives them (UI-API.md 1.304)
               "task_limit",        # owner API 1.330: each task's `limit` in GET /ui/state, GET /ui/mobile and GET
                                    # /ui/mobile/task/<id> is its own wait (held_task_limit); an app reads a task's wait
                                    # from it alone, and from its agent's `limit` on a hub without this name
               "agent_spelling",    # the owner, 25 November 2026 ("it doesn't let me use upper case the first letter
                                    # of the bot"): agents[].spelling of GET /ui/state and GET /ui/mobile, kept in
                                    # team.json, and the `spelling` of the routes that add and rename an agent
                                    # (UI-API.md 1.339)
               "server_made",       # F17 design A, Setup's piece SP1 (the owner's rule of 22 November 2026, "my mac is
                                    # just a client"): the signed records of the servers that clients made (GET and
                                    # POST /ui/servers/made, POST /ui/servers/made/swept) and the mark of an install's
                                    # end (POST /ui/servers/<server>/install-ended, servers[].install_ended of GET
                                    # /ui/servers); nothing on the owner's screen (UI-API.md 1.362)
               "ui_state_stream",   # durable state cursor and /ui/stream
               "state_changes",     # the owner, 26 November 2026 ("can yuo do them all?" to the resource findings):
                                    # GET /ui/state?changes=1&base=<window> gives only what changed since the window
                                    # that the reader holds, and the whole window when the hub no longer holds it
                                    # (state_answer, UI-API.md 1.370)
               "company_large",     # piece 4 of the company's logo (the Teams coordinator's D149 and D150): this hub's
                                    # POST /ui/company takes png128, the large logo beside the small one (UI-API.md
                                    # 1.398). Always listed, also with no Teams: the route itself says teams_off
               "kept_logins",       # design B1 of backlog item 25 (Miguel's card N-509, "Keep them, and show them in
                                    # Secrets"): GET /ui/vault/kept, the secrets that a restore of an older copy kept
                                    # out of removal, and their Put back and Delete for good
                                    # (api/changes/kept_logins.md)
               "phone_answer_receipts"]     # plan A-604, section 3: a phone's press names what it was shown and is
                                    # checked at the hub, with one receipt (api/changes/phone_answer_receipts.md)
# The junction: each lane adds its own feature name here, and /ui/state and /ui/mobile both answer with this one list.
# Two names are not here because they are not always true: central_vault, which ui_features() adds only while the
# central vault answers (central_ok), and contact_roles, only while the fleet setting contacts.v2 is on: the app
# shows its Roles card (AUTONOMY.md 5.1) only then, so the owner sees nothing new before the switch.
