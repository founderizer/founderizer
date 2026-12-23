"""The hub's refusal words: one table of the sentences that a person reads in an app, each with a code.

A refusal answers `{"error": <the hub's English>}`. A refusal that has a code answers `code` and, when its words hold a
value, `names` beside it (UI-API.md, "A refusal's code and its names"). The English stays as the hub writes it: old apps,
the owner's own AI and the logs read `error`. An app that knows the code shows its own words in the device's language and
puts the names in them; any other app shows `error`, as it always did.

WORDS holds `code -> the English, with {name} holes`. The sentence is the unit: two sentences are two codes, also when
they mean the same, and a code is never used again for another sentence. A hole is a plain name (`{server}`), and the
call that refuses gives each name, so the English, the code and the names cannot drift apart.

At a raise site (hub.py):

    raise Refusal(404, code="no_such_agent")
    raise Refusal(409, code="server_silent", names={"server": server})
    raise Conflict(code="team_changed", sha256=current)
    raise refusal_words.Coded("some_code", agent=name)                     # a check that raises ValueError
    return self.json(409, refusal_words.answer("hub_changed"))             # an answer written by hand

and each route that turns an exception into `error` writes `refusal_body(e)`, so that `code`, `names` and the other
fields of the exception reach the answer.

This module imports nothing of the hub, so that app/vectors/make_vectors.py can write WORDS as `refusal-codes.json`
(the file that the apps' tests read) and every file of the hub can import it. A new code is a new key here, in the
commit that raises it: test_refusal_words.py fails for a code that a raise site names and this table does not hold.
"""
import re
import string

NAME_MOST = 200         # a name is a text of at most this many characters, or a whole number
CODE = re.compile(r"[a-z0-9_]{2,40}")           # the letters of a code: small letters, digits and _, 2 to 40
HOLE = re.compile(r"[a-z][a-z0-9_]*")           # the letters of a hole's name

WORDS = {
    # the app's state is of an older generation of the hub's database than the hub's own (a restore, a new hub)
    "hub_changed": "Something changed in Founderizer. Refresh and try again.",
    "hub_changed_sending": "Something changed in Founderizer. Refresh before sending.",
    "duty_changed": "This responsibility has changed. Review it again before you continue.",
    "task_changed": "A detail in this task has changed. Review the task again.",
    "item_changed": "This task item has changed. Check the list again.",
    # another change to team.json came first
    "team_changed": "Your team settings have changed. Refresh to see the latest settings.",
    "team_changed_lines": "Your team settings have changed. Refresh to see who reports to whom.",
    # a command of the owner tools (an AI session's hand) that sets a value of an agent whose saved text holds a login
    # registered later: the tool read it masked (SPEC-V34 3.A1.3, hub.masked_settings_guard)
    "masked_settings_protected": "These saved settings for this agent contain sign-in details: {fields}. Only the "
                                 "owner can view or change those details in Founderizer on their computer.",
    # a name that the hub does not hold
    "no_such_agent": "Couldn't find this agent.",
    "no_such_chat_stop": "Founderizer couldn't find this chat restriction.",
    "chat_stop_tool_unavailable": "Founderizer can't check which chats are blocked until the stored data is repaired.",
    "no_such_server": "Couldn't find this server.",
    "no_such_task": "Couldn't find this task.",
    # a registered login in words, in a file, or on its way to a page
    "login_as_text": "You can't send saved sign-in details as text.",
    "login_as_file": "You can't send saved sign-in details as a file.",
    "login_not_shown": "You can't view saved sign-in details as text.",
    # a request_id that came back with another command, message, file or content
    "command_reused": "Founderizer already used this reference for a different action.",
    "command_reused_message": "Founderizer already used this reference for a message from the owner. Send the reply "
                              "with a new reference.",
    "command_reused_file": "Founderizer already used this reference for another file.",
    "command_reused_content": "Founderizer already used this reference for different content or a different recipient.",
    # a command that the hub claimed and did not finish
    "command_interrupted": "This action was interrupted. Founderizer couldn't confirm whether it worked. Check the "
                           "result first. If the action didn't take effect, start a new request to try again.",
    # the hub's own checkout
    "revision_unreadable": "Founderizer can't check which version it's running.",
    "knowledge_unread": "Founderizer can't open the knowledge files right now. Try again in a moment.",
    "knowledge_key": "This text looks like it contains an access key. Agents can read knowledge files. Use Add secret "
                     "to save the key and remove it from the file.\n\nIf it isn't a key, choose to keep the text when "
                     "Founderizer asks. If you're using AI, ask the owner to save the text in Founderizer.",
    "profile_unread": "Founderizer can't open the profile for {agent} right now. Try again in a moment.",
    # an AI session's or a program's write of a profile that the hub reads masked (SPEC-V34 3.A1.3): it holds a
    # registered login, so the answer gives no sha256 and the owner changes it in the app
    "masked_profile_protected": "Founderizer hides this profile because it contains saved sign-in details. AI and "
                                "other programs can't replace it. The owner can change it in Founderizer.",
    # a slice of a trigger run's reason whose reason_sha256 names a reason that is no longer the run's (SPEC-V34 3.A4.4)
    "run_changed": "The reason this automation started has changed. Open the automation again to see the latest "
                   "details.",
    # a slice of one item of a Release B read whose digest names an item that is no longer there as it was (SPEC-V34
    # B3.4, B3.5, B4.2): a task's thread record, a message or report of the owner's chat, a record of the history
    "event_changed": "This entry in the task history has changed. Open the task history again to see the latest "
                     "details.",
    "message_changed": "This message has changed. Open the chat again to see the latest version.",
    "history_changed": "This history entry has changed. Search the history again to see the latest details.",
    "signature_unchecked": "Founderizer couldn't verify your approval. Please approve the request again.",
    # a server and its service
    "server_silent": "{server} hasn't checked in for 10 minutes. Make sure it's on.",
    "server_no_service": "Founderizer can't manage {server} because this server was connected without a connection "
                         "code.",
    # an owner request (a Needs-you item)
    "request_answered": "This request has already been answered.",
    # a phone's press that names what it was shown (owner feature phone_answer_receipts): it opens the current question
    "fleet_mismatch": "this answer is for another fleet; open the current question",
    "need_changed": "the question changed since it was shown; open the current question",
    "need_expired": "the notice of this question is too old for an answer; open the current question",
    "need_not_on_phone": "this question is answered in the app, not from a notice; open the current question",
    "press_fields_missing": "this press did not say what it was shown; open the current question",
    "no_such_need": "Founderizer couldn't find this card in Needs you.",
    "card_changed": "This card has changed. Open it again to see the latest details.",
    # an AI session's words to a card that has its own answers (hub.request_hand "tool")
    "card_words_from_tool": "AI and other programs can only submit the answer the owner selected on this card. Send "
                            "any other comments to the agent in a message. The card will stay open for the owner to "
                            "answer.",
    # the press of an app that shows no steps, of an option that goes on to the next question of a card with steps
    # (hub.need_step_answer, UI-API.md 1.404): an older app of the owner's. A connected app and an AI session get
    # other words, as their Founderizer is the newest
    "steps_newest_app": "This card has more questions. Use the latest version of Founderizer to answer them.",
    # a bind of an outside identity to the owner or to a person, from a hand that is not the owner's own (an AI
    # session or a program: the Door's ruling of 28 November 2026, UI-API.md 1.395). Each one names the place of the
    # Founderizer app where the owner does it
    "handle_from_tool": "Only the owner can add a person's chat username in Founderizer on their computer. Open "
                        "People, find someone who sent a message and hasn't received a reply, then select Add.",
    "invite_from_tool": "AI and other programs can only create a Telegram invitation for someone whose role has no "
                        "access and who has never had a chat username. The owner can give them more access later by "
                        "opening their profile in Founderizer on the owner's computer.",
    "role_from_tool": "If someone has or previously had a chat username or a pending invitation, only the owner can "
                      "give them a role that includes access to the agent's tools. In Founderizer on the owner's "
                      "computer, open the person's profile or the role's page.",
    "unblock_from_tool": "Only the owner can unblock this person. Open the person's profile in Founderizer on the "
                         "owner's computer.",
    "chat_account_from_tool": "Only the owner can remove a chat account or move it to another chat app. In Founderizer "
                              "on the owner's computer, open the account's card and select Remove bot or Remove "
                              "number.",
    "token_from_tool": "AI and other programs can only save the first key for a new bot. Only the owner can replace or "
                       "remove this bot's key. In Founderizer on the owner's computer, open the bot's card and select "
                       "Change key or Remove bot.",
    # a bot whose token an AI session or a program saved: no owner code and no invite goes to it (UI-API.md 1.395)
    "bot_not_confirmed": "No bot can accept this code or invitation yet. The owner needs to save a new bot key in the "
                         "latest version of Founderizer. The bot still works for its agent.\n\nFirst, the owner needs "
                         "to reset the key in their own account.\n\nDiscord: Open the Developer Portal, select the "
                         "app, then select Bot and Reset Token.\n\nTelegram: Open @BotFather, send /revoke and select "
                         "the bot to get a new key.\n\nThe old key will stop working. Update Founderizer, open the "
                         "bot's card, select Change key, paste the new key and select Save.",
    # the owner's Save of a token that a save which confirmed nothing brought (UI-API.md 1.395): a tool's, or his own
    # in an older app
    "token_seen": "This bot key was previously saved outside the latest version of Founderizer. Pasting it again won't "
                  "confirm ownership. Reset the key in your account.\n\nDiscord: Open the Developer Portal, select the "
                  "app, then select Bot and Reset Token.\n\nTelegram: Open @BotFather, send /revoke and select the bot "
                  "to get a new key.\n\nThe old key will stop working. Paste the new key here and select Save.",
    "whatsapp_from_tool": "Only the owner can connect or disconnect a WhatsApp number or scan its QR code. In "
                          "Founderizer on the owner's computer, open the agent's People page and select the WhatsApp "
                          "card.",
    "request_unknown": "Couldn't find this request.",
    "request_unknown_ended": "Couldn't find this request. Founderizer removes requests when their tasks end.",
    # a phone that calls from an address that no owner device has
    "not_owner_device": "{address} isn't registered as an owner's device. Check the list of devices authorized for the "
                        "owner.",
    "not_owner_device_no_code": "{address} isn't registered as an owner's device. This code can't be used to add one.",
    # an agent that is busy
    "agent_mid_turn": "{agent} is working right now. Move the agent when it finishes.",
    "agent_open_signin": "Sign-in is already in progress for {agent}. Finish signing in or wait for the request to "
                         "expire. Then try again.",
    # a one-time rule of "On a schedule" whose time has passed: its Resume (WAKEUPS-INTERFACE.md 8)
    "time_passed": "That time has already passed. Choose a later time.",
    # Google's Connect and Disconnect (UI-API.md 1.185)
    "google_file_mode": "Founderizer needs a private file for your Google account details. Only Founderizer should be "
                        "able to read or change it.",
    "google_file_unreadable": "Founderizer can't read your saved Google account details because they're in an "
                              "unexpected format.",
    # the sealed Google file (since owner API 1.202): its key file cannot be read now, or its key no longer opens it
    "google_file_key": "Founderizer can't access the key that protects your Google account details right now.",
    "google_file_lost": "Founderizer can't open your saved Google account details. Reconnect each Google account.",
    "google_no_client": "This version of Founderizer doesn't support Google connections. Update Founderizer, then "
                        "connect again.",
    "google_no_secret": "Founderizer couldn't start the Google connection because it couldn't get the information it "
                        "needs from founderizer.com. Try again in a few minutes.",
    "connect_stale": "This connection request expired or was replaced by a newer one. Select Connect again.",
    "google_refused": "Google declined the connection ({reason}). Select Connect again.",
    "google_revoked_during": "The account was disconnected before setup finished, so it isn't connected. Select "
                             "Connect again.",
    # a Drive folder of one account for some agents (POST /ui/team/google with folder)
    "drive_folder_link": "Enter a link to a Google Drive folder.",
    "drive_folder_account": "{account} is disconnected from Google Drive. Reconnect this account.",
    "drive_folder_unseen": "{account} can't open this folder. Share it with {account} or connect the account that owns "
                           "it.",
    "drive_folder_file": "This link opens a file. Enter a folder link instead.",
    "drive_folder_google": "Couldn't get the folder details from Google ({reason}). Try again.",
    # a grant of one of the product's own repositories, which the door refuses in every fleet (POST /ui/team/repos,
    # POST /ui/resources, and the same words for the manager's grant_access and the Give card of a Needs-you item)
    "repo_vendor": "Founderizer blocks access to {repo} for all teams. Leave it out of the list.",
    # the package of a program server, as its registry gives it (POST /ui/mcp/package, UI-API.md 1.187)
    "package_unknown": "{registry} doesn't offer {name}.",
    "package_unread": "Couldn't get details from {registry} about {name} ({http_status}).",
    "package_registry_away": "Can't connect to {registry} right now.",
    "package_record_large": "The details for {name} on {registry} exceed the {megabytes} MB limit.",
    "package_no_record": "{registry} didn't provide any details about {name}.",
    "package_no_version": "{registry} doesn't offer version {version} of {name}.",
    "package_too_new": "{name} {version} was released on {day}, less than {days} days ago.",
    "package_too_new_older": "{name} {version} was released on {day}, less than {days} days ago. The latest version "
                             "that meets the waiting period is {newest}.",
    "package_none_old": "No version of {name} is at least {days} days old yet.",
    # the official MCP Registry (POST /ui/mcp/find)
    "mcp_registry_away": "Can't connect to the tool directory right now.",
    "mcp_registry_no_list": "The tool directory didn't return a list of tools.",
    # an MCP server's Connect (POST /ui/mcp/connect)
    "mcp_no_endpoints": "The connected tool {server} didn't provide the information needed to sign in ({reason}).",
    # a server whose url a session would replace (lifecycle.MCP_EXPANDS), and a token of such a text (mcp._tokens)
    "mcp_url_replaced": "Founderizer can't open {server} or let you sign in because part of the tool's address can "
                        "change automatically. Ask an agent with access to Founderizer tools to correct the address or "
                        "remove the tool.",
    "mcp_token_refused": "Founderizer couldn't save your sign-in for {server} because the tool provided an unusable "
                         "access key. Signing in again won't help. The tool provider needs to fix this.",
    "server_name_kept": "This server is named {name} in Tailscale. Founderizer reserves that name for its own use. "
                        "Open Tailscale, rename the server, then repeat the connection step.",
    # an agent's browser on a Linux server (build plan 04, S3; UI-API.md 1.218): its Shell box (D2), a server that runs
    # none (D8), and a server with no room for it (D6)
    "browser_shell_off": "{agent} needs computer access to use a web browser on a Linux server. Turn on Computer "
                         "access or turn off Web browser.",
    "browser_server": "{server} can't run a web browser for an agent. This version requires a compatible Linux server "
                      "separate from the server that runs Founderizer.",
    "browser_no_room": "{server} doesn't have enough memory for the other agents and the web browser for {agent}. Turn "
                       "off Web browser for this agent first, or move the agent to a server with more memory.",
    # the move's two cases of D6, each with its own words: a server whose room is full with the agent counted there,
    # and one whose reading does not say its room (browser_no_room stays for the apps that know it)
    "browser_no_place": "{server} doesn't have enough memory for the web browser for {agent}. Turn off Web browser for "
                        "this agent first, or move the agent to a server with more memory.",
    "browser_room_unknown": "Founderizer couldn't check how much memory {server} has available for web browsers. Turn "
                            "off Web browser for {agent} first, or move the agent to another server.",
    # a person and their handles: the people routes, and a person's Telegram invite (CHAT-APPS.md 19.4)
    "no_such_person": "Couldn't find this person.",
    "person_blocked": "You blocked this person.",
    "person_handles_most": "You can add up to {most} usernames per person.",
    # a new person at the fleet's most people (hub.person_add_rows: POST /ui/people, and the let-in of a role's code of
    # the join wire), and a handle that the owner or another person has (hub.person_handle_free), with the English of
    # before, so that a let-in reads the code and never the words
    "people_most": "Your team has reached the limit of {most} people.",
    "handle_owner": "This username belongs to you. You can't assign it to another person.",
    "handle_taken": "Someone else already uses this {app} username.",
    "agent_no_telegram_bot": "{agent} doesn't have a Telegram bot.",
    "bot_name_unknown": "The bot's name isn't available yet. Try again once the bot is connected.",
    # a bot's token (POST /ui/chat-apps/<account>/token)
    "token_bot_account": "You can only use a bot key with a Discord or Telegram account.",
    # Take over for an agent on a Linux server (build plan 04, S6; UI-API.md 1.225): the item, the agent's screen, and
    # what its server said
    "takeover_closed": "This request has already been answered or closed.",
    "takeover_no_screen": "Can't show the screen for {agent} right now. The server or Founderizer isn't ready yet.",
    "takeover_late": "The server for {agent} took too long to share its screen. Select Take over again.",
    "takeover_no_browser": "The web browser for {agent} isn't running. You can take control when it opens.",
    "takeover_provider": "The web browser for {agent} is on an AI provider's website. You can't take control on these "
                         "sites.",
    "takeover_screen_failed": "The server for {agent} couldn't share its screen. Select Take over again.",
    # a message about a task or a job (POST /ui/messages `about`, UI-API.md 1.279) to an agent whose chat cannot read
    # that task: neither its agent nor its requester, or a task of a narrowed pair
    "about_unreadable": "{agent} can't see this work in the chat, so you can't send the agent a message about it.",
    # a Teams part (hub.need_teams, the one place that raises both): the fleet has no Founderizer for Teams, or it
    # has it and the hub has not loaded the part. The words are the design's proposal (teams-design-1, E3 and E4):
    # no route raises them before the seam that loads a part, and their words wait for the owner's yes to them.
    "teams_off": "Your team needs Founderizer Business to use this feature.",
    "teams_part_missing": "Your team has Founderizer Business, but Founderizer couldn't load this feature.",
    # an answer of a request for a new value of a key that the fleet holds with another key, or with that key before
    # the owner replaced its value (POST /ui/needs/<id>/secret, UI-API.md 1.295)
    "secret_value_asked": "Enter the new value for {name} in the request form.",
    # a new value of a door key of one setting of an app on a host (POST /ui/secrets/add, UI-API.md 1.295)
    "secret_app_setting": "{name} is an app setting. Change it on the computer where the app is installed.",
    # the Teams part role_sets, a role's set of access (teams-design-3, 3.7): its own two refusals, which only its
    # Teams file raises (a part's other refusals are its own, teams-design-1, 3.8). The words are the design's proposal
    "role_sets_contacts_off": "You need to enable Contacts before you can set permissions for a role.",
    "role_no_set": "The role {role} doesn't grant any permissions on its own.",
    # the Teams part person_links, a member's Founderizer app (teams-design-4, 4.4): the join item's answer (a typed
    # code that no ask has or that two asks have, a file with it), and the owner's invite (a person with no agent, a row
    # whose device joined, a fleet on another release channel). The words are the design's; they wait for the owner's
    # yes to them and to their Spanish. link_file is the area Vault, keys and access's (decision D10): the key file of
    # the links does not open, and the hub never makes a new key in its place
    "join_no_code": "No device is displaying this code.",
    "join_two": "Two devices are displaying the same code. Send a new invitation.",
    "join_file": "You can't attach a file to this answer.",
    "link_no_agent": "This person can't chat with any agents yet.",
    "link_active": "A device is already connected. Remove it from the list before sharing again.",
    "link_channel": "Your team isn't using an official version of Founderizer, so you can't create an invitation.",
    "link_file": "Founderizer can't open the file it needs to connect devices.",
    # the key of a new key file cannot be read now (decision D72 b: the file that its key no longer opens waits)
    "link_key": "Founderizer can't access the key it needs to connect devices. Try again in a minute.",
    # the bound of the rows with an invite or a device (decision D72 e: the mailbox's boxes for one licence)
    "link_most": "Your team has reached the limit of {most} invitations and connected devices combined. Remove one "
                 "before adding another.",
    # an invite asked by an AI session or a program (teams-design-4, section 6; decision D68 e): its line never reaches
    # a transcript
    "link_from_tool": "You can only create an invitation in Founderizer on your Mac. AI and other programs can't "
                      "create one for you.",
    # an owner link code asked by an AI session or a program (UI-API.md 1.400): whoever sends that code becomes the
    # owner in that chat app
    "owner_code_from_tool": "Only the owner can create a code to connect their chat account. They need to do this in "
                            "Founderizer on their computer.",
    # a copy of the fleet (GET /ui/backup): the hub's disk has no room for its passing files now, or its records need
    # the fields of Zip64 and the request did not say X-Fleet-Zip64: 1 (hub.COPY_ZIP64), the header of a client that
    # reads them (F14 piece 8), as an app of an older release does not. The sizes are written as the Mac app writes a
    # size ("1.2 GB")
    "copy_no_room": "Your server has {free} of free space. Founderizer needs {need} to create a backup.",
    "copy_over_format": "Your team's data exceeds 2 GB. Founderizer can't save that much data in a single backup yet.",
    # a copy that comes back (POST /ui/restore): the hub's disk has no room for its body or for the files that it states.
    # "at least": at the head the hub knows the body's length and not the records that the copy will unpack beside it
    # (the hub-side second reader's note 2, 22 November 2026)
    "restore_no_room": "Your server has {free} of free space. You need at least {need} to restore this backup.",
    # the owner's Update press while a copy of the fleet is on its way (start_release_work): the update waits for it,
    # and a fleet whose automatic updates are off takes it at his next press (the first validator, 22 November 2026)
    "update_waits_for_copy": "Founderizer is backing up your team ({copy}). Wait for the backup to finish, then select "
                             "Update again.",
    # a request that finds each place of its kind taken (hub.BUSY_SAID, api/changes/http_connection_bounds.md): the
    # connections of a full hub, its long waits, or the bodies of files that still come. A 503 with Retry-After: 2
    "hub_busy": "Founderizer is busy. Try again in a moment.",
}


def holes(words):
    """The names that the English holds, in the order that they first come: "{a} and {b} and {a}" gives ("a", "b")."""
    return tuple(dict.fromkeys(field for _, field, _, _ in string.Formatter().parse(words) if field is not None))


def shown(names):
    """`names` as an answer carries them: each value a text of at most NAME_MOST characters, or a whole number. A name
    is written in the words as the app shows it (an agent by its role); only a longer text is cut, in `names` alone."""
    out = {}
    for key, value in names.items():
        if isinstance(value, int) and not isinstance(value, bool):
            out[key] = value
            continue
        value = str(value)
        out[key] = value if len(value) <= NAME_MOST else value[:NAME_MOST - 1] + "…"
    return out


def words(code, names=None, table=None):
    """The English of `code` with `names` in its holes. A KeyError names the code or the hole that is wrong: a call that
    gives the wrong names is a mistake of the code, and test_refusal_words.py finds it before a release."""
    return (WORDS if table is None else table)[code].format(**(names or {}))


def fields(code, names=None, extra=None):
    """The fields of an answer beside `error`, in the order that every refusal gives them: `extra` (a Conflict's current
    value, the `why` of a shared refusal), then `code`, then `names`. names None: the words hold no name, and the answer
    has no `names`."""
    out = dict(extra or {}, code=code)
    if names is not None:
        out["names"] = names
    return out


def answer(code, **names):
    """The whole body of a refusal that a route writes by hand (`self.json(409, answer("hub_changed"))`): what
    refusal_body gives for a Refusal of the same code and names."""
    return dict(fields(code, shown(names) or None), error=words(code, names))


class Coded(ValueError):
    """A check that says no with a code. It is a ValueError, so each route that turns a ValueError into a 400 takes it
    as before, and its words come from the table. `extra` holds `code` and `names` (none when there is no name), which
    refusal_body writes into the answer."""

    def __init__(self, code, **names):
        super().__init__(words(code, names))
        self.code, self.names = code, shown(names)
        self.extra = fields(code, self.names or None)


def refusal_body(e):
    """The answer of an exception that a route turns into `error`: its words, and each field of its `extra` (the code
    and the names of a coded refusal, the current value of a Conflict). An exception with no `extra` answers `error`
    alone, as every route did before a refusal had a code."""
    return dict(getattr(e, "extra", {}), error=str(e))
