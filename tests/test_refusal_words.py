"""A refusal's code and its names (refusal_words.py, and the places of the hub that use it).

The hub keeps its English in `error` and adds a `code` beside it, and `names` for the values inside the words. An app
shows its own words for a code that it knows and `error` for another, so the English changes only with the apps' own
table (RefusalWords.swift and the vectors, as on 21 December 2026, the plain words that the owner approved on 20
December), and each code must stay the one sentence that it was given for. This file holds that: the table, the places
of the hub that name a code, the English of every code (written out here, so that a change of the table is a change of
this file too), and the three ways that an exception reaches an answer.

It needs no fleet and no hub process: a database in memory that never syncs to the disk, a handler with no socket, and
one test hub (OwnerAPI) for a route of the real server."""
import ast
import json
import os
import re
import sqlite3
import string
import tempfile
import unittest
import uuid
from unittest.mock import patch

import hub
import refusal_words
from refusal_words import CODE, HOLE, WORDS, Coded, answer, fields, holes, refusal_body, shown, words
from test_ui_api import OwnerAPI, own_files, quick
from leftovers import ROOT, hub_code_files, hub_source

KIT = ROOT

# The English of each code, with a name in `{}` where the words hold one: the plain words of 21 December 2026, which
# took the place of what hub.py wrote before it had codes. The table must give each of these word for word: an app
# shows `error` to every code that it does not know, and the owner's own AI, the logs and the old apps read it.
OLD = {
    "hub_changed": "Something changed in Founderizer. Refresh and try again.",
    "hub_changed_sending": "Something changed in Founderizer. Refresh before sending.",
    "duty_changed": "This responsibility has changed. Review it again before you continue.",
    "task_changed": "A detail in this task has changed. Review the task again.",
    "item_changed": "This task item has changed. Check the list again.",
    "team_changed": "Your team settings have changed. Refresh to see the latest settings.",
    "team_changed_lines": "Your team settings have changed. Refresh to see who reports to whom.",
    "masked_settings_protected": "These saved settings for this agent contain sign-in details: {fields}. Only the "
                                 "owner can view or change those details in Founderizer on their computer.",
    "no_such_agent": "Couldn't find this agent.",
    "no_such_chat_stop": "Founderizer couldn't find this chat restriction.",
    "chat_stop_tool_unavailable": "Founderizer can't check which chats are blocked until the stored data is repaired.",
    "no_such_server": "Couldn't find this server.",
    "no_such_task": "Couldn't find this task.",
    "login_as_text": "You can't send saved sign-in details as text.",
    "login_as_file": "You can't send saved sign-in details as a file.",
    "login_not_shown": "You can't view saved sign-in details as text.",
    "command_reused": "Founderizer already used this reference for a different action.",
    "command_reused_message": "Founderizer already used this reference for a message from the owner. Send the reply "
                              "with a new reference.",
    "command_reused_file": "Founderizer already used this reference for another file.",
    "command_reused_content": "Founderizer already used this reference for different content or a different recipient.",
    "command_interrupted": "This action was interrupted. Founderizer couldn't confirm whether it worked. Check the "
                           "result first. If the action didn't take effect, start a new request to try again.",
    "revision_unreadable": "Founderizer can't check which version it's running.",
    "knowledge_unread": "Founderizer can't open the knowledge files right now. Try again in a moment.",
    "profile_unread": "Founderizer can't open the profile for {agent} right now. Try again in a moment.",
    "masked_profile_protected": "Founderizer hides this profile because it contains saved sign-in details. AI and "
                                "other programs can't replace it. The owner can change it in Founderizer.",
    "run_changed": "The reason this automation started has changed. Open the automation again to see the latest "
                   "details.",
    "event_changed": "This entry in the task history has changed. Open the task history again to see the latest "
                     "details.",
    "message_changed": "This message has changed. Open the chat again to see the latest version.",
    "history_changed": "This history entry has changed. Search the history again to see the latest details.",
    "signature_unchecked": "Founderizer couldn't verify your approval. Please approve the request again.",
    "server_silent": "{server} hasn't checked in for 10 minutes. Make sure it's on.",
    "server_no_service": "Founderizer can't manage {server} because this server was connected without a connection "
                         "code.",
    "request_answered": "This request has already been answered.",
    "fleet_mismatch": "this answer is for another fleet; open the current question",
    "need_changed": "the question changed since it was shown; open the current question",
    "need_expired": "the notice of this question is too old for an answer; open the current question",
    "need_not_on_phone": "this question is answered in the app, not from a notice; open the current question",
    "press_fields_missing": "this press did not say what it was shown; open the current question",
    "no_such_need": "Founderizer couldn't find this card in Needs you.",
    "card_changed": "This card has changed. Open it again to see the latest details.",
    "card_words_from_tool": "AI and other programs can only submit the answer the owner selected on this card. Send "
                            "any other comments to the agent in a message. The card will stay open for the owner to "
                            "answer.",
    "steps_newest_app": "This card has more questions. Use the latest version of Founderizer to answer them.",
    # a bind of an outside identity from a hand that is not the owner's own (UI-API.md 1.395)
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
    "bot_not_confirmed": "No bot can accept this code or invitation yet. The owner needs to save a new bot key in the "
                         "latest version of Founderizer. The bot still works for its agent.\n\nFirst, the owner needs "
                         "to reset the key in their own account.\n\nDiscord: Open the Developer Portal, select the "
                         "app, then select Bot and Reset Token.\n\nTelegram: Open @BotFather, send /revoke and select "
                         "the bot to get a new key.\n\nThe old key will stop working. Update Founderizer, open the "
                         "bot's card, select Change key, paste the new key and select Save.",
    "token_seen": "This bot key was previously saved outside the latest version of Founderizer. Pasting it again won't "
                  "confirm ownership. Reset the key in your account.\n\nDiscord: Open the Developer Portal, select the "
                  "app, then select Bot and Reset Token.\n\nTelegram: Open @BotFather, send /revoke and select the bot "
                  "to get a new key.\n\nThe old key will stop working. Paste the new key here and select Save.",
    "chat_account_from_tool": "Only the owner can remove a chat account or move it to another chat app. In Founderizer "
                              "on the owner's computer, open the account's card and select Remove bot or Remove "
                              "number.",
    "token_from_tool": "AI and other programs can only save the first key for a new bot. Only the owner can replace or "
                       "remove this bot's key. In Founderizer on the owner's computer, open the bot's card and select "
                       "Change key or Remove bot.",
    "whatsapp_from_tool": "Only the owner can connect or disconnect a WhatsApp number or scan its QR code. In "
                          "Founderizer on the owner's computer, open the agent's People page and select the WhatsApp "
                          "card.",
    "request_unknown": "Couldn't find this request.",
    "request_unknown_ended": "Couldn't find this request. Founderizer removes requests when their tasks end.",
    "not_owner_device": "{address} isn't registered as an owner's device. Check the list of devices authorized for the "
                        "owner.",
    "not_owner_device_no_code": "{address} isn't registered as an owner's device. This code can't be used to add one.",
    "agent_mid_turn": "{agent} is working right now. Move the agent when it finishes.",
    "agent_open_signin": "Sign-in is already in progress for {agent}. Finish signing in or wait for the request to "
                         "expire. Then try again.",
    "time_passed": "That time has already passed. Choose a later time.",
    "google_file_mode": "Founderizer needs a private file for your Google account details. Only Founderizer should be "
                        "able to read or change it.",
    "google_file_unreadable": "Founderizer can't read your saved Google account details because they're in an "
                              "unexpected format.",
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
    # the lane "Drive folders" (POST /ui/team/google with folder)
    "drive_folder_link": "Enter a link to a Google Drive folder.",
    "drive_folder_account": "{account} is disconnected from Google Drive. Reconnect this account.",
    "drive_folder_unseen": "{account} can't open this folder. Share it with {account} or connect the account that owns "
                           "it.",
    "drive_folder_file": "This link opens a file. Enter a folder link instead.",
    "drive_folder_google": "Couldn't get the folder details from Google ({reason}). Try again.",
    # a grant of one of the product's own repositories (the area "Vault, keys and access", 20 November 2026)
    "repo_vendor": "Founderizer blocks access to {repo} for all teams. Leave it out of the list.",
    # the knowledge key rule (owner API 1.335): a knowledge file's write that holds what looks like a key
    "knowledge_key": ("This text looks like it contains an access key. Agents can read knowledge files. Use Add secret "
                      "to save the key and remove it from the file.\n\nIf it isn't a key, choose to keep the text when "
                      "Founderizer asks. If you're using AI, ask the owner to save the text in Founderizer."),
    # the lane "Any MCP server: install and sign-in" (UI-API.md 1.187)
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
    "mcp_registry_away": "Can't connect to the tool directory right now.",
    "mcp_registry_no_list": "The tool directory didn't return a list of tools.",
    "mcp_no_endpoints": "The connected tool {server} didn't provide the information needed to sign in ({reason}).",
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
    "browser_no_place": "{server} doesn't have enough memory for the web browser for {agent}. Turn off Web browser for "
                        "this agent first, or move the agent to a server with more memory.",
    "browser_room_unknown": "Founderizer couldn't check how much memory {server} has available for web browsers. Turn "
                            "off Web browser for {agent} first, or move the agent to another server.",
    "no_such_person": "Couldn't find this person.",
    "person_blocked": "You blocked this person.",
    "person_handles_most": "You can add up to {most} usernames per person.",
    "people_most": "Your team has reached the limit of {most} people.",
    "handle_owner": "This username belongs to you. You can't assign it to another person.",
    "handle_taken": "Someone else already uses this {app} username.",
    "agent_no_telegram_bot": "{agent} doesn't have a Telegram bot.",
    "bot_name_unknown": "The bot's name isn't available yet. Try again once the bot is connected.",
    "token_bot_account": "You can only use a bot key with a Discord or Telegram account.",
    # Take over for an agent on a Linux server (build plan 04, S6; UI-API.md 1.225)
    "takeover_closed": "This request has already been answered or closed.",
    "takeover_no_screen": "Can't show the screen for {agent} right now. The server or Founderizer isn't ready yet.",
    "takeover_late": "The server for {agent} took too long to share its screen. Select Take over again.",
    "takeover_no_browser": "The web browser for {agent} isn't running. You can take control when it opens.",
    "takeover_provider": "The web browser for {agent} is on an AI provider's website. You can't take control on these "
                         "sites.",
    "takeover_screen_failed": "The server for {agent} couldn't share its screen. Select Take over again.",
    # a message about a task or a job, to an agent whose chat cannot read it (owner feature message_about, UI-API.md
    # 1.279)
    "about_unreadable": "{agent} can't see this work in the chat, so you can't send the agent a message about it.",
    # a Teams part, which hub.need_teams refuses (teams-design-1, 3.8)
    "teams_off": "Your team needs Founderizer Business to use this feature.",
    "teams_part_missing": "Your team has Founderizer Business, but Founderizer couldn't load this feature.",
    # a request for a new value of a key that the fleet holds (the area "Vault, keys and access", UI-API.md 1.295)
    "secret_value_asked": "Enter the new value for {name} in the request form.",
    "secret_app_setting": "{name} is an app setting. Change it on the computer where the app is installed.",
    # the Teams part role_sets (teams-design-3, 3.7): its own two, which its Teams file raises (PART_CODES)
    "role_sets_contacts_off": "You need to enable Contacts before you can set permissions for a role.",
    "role_no_set": "The role {role} doesn't grant any permissions on its own.",
    # the Teams part person_links (teams-design-4, 4.4, the area Vault's link_file, D72's link_key and link_most): its own ten
    # (PART_CODES)
    "join_no_code": "No device is displaying this code.",
    "join_two": "Two devices are displaying the same code. Send a new invitation.",
    "join_file": "You can't attach a file to this answer.",
    "link_no_agent": "This person can't chat with any agents yet.",
    "link_active": "A device is already connected. Remove it from the list before sharing again.",
    "link_channel": "Your team isn't using an official version of Founderizer, so you can't create an invitation.",
    "link_file": "Founderizer can't open the file it needs to connect devices.",
    "link_key": "Founderizer can't access the key it needs to connect devices. Try again in a minute.",
    "link_most": "Your team has reached the limit of {most} invitations and connected devices combined. Remove one "
                 "before adding another.",
    "link_from_tool": "You can only create an invitation in Founderizer on your Mac. AI and other programs can't "
                      "create one for you.",
    "owner_code_from_tool": "Only the owner can create a code to connect their chat account. They need to do this in "
                            "Founderizer on their computer.",
    # a copy of the fleet that the hub's disk has no room for, or whose records need Zip64 (F14 piece 1)
    "copy_no_room": "Your server has {free} of free space. Founderizer needs {need} to create a backup.",
    "copy_over_format": "Your team's data exceeds 2 GB. Founderizer can't save that much data in a single backup yet.",
    # a copy coming back that the hub's disk has no room for (F14 piece 3)
    "restore_no_room": "Your server has {free} of free space. You need at least {need} to restore this backup.",
    # the Update press while a copy is on its way (F14, the first validator's ask of 22 November 2026)
    "update_waits_for_copy": "Founderizer is backing up your team ({copy}). Wait for the backup to finish, then select "
                             "Update again.",
    # a request that finds each place of its kind taken (R11, 1 December 2026)
    "hub_busy": "Founderizer is busy. Try again in a moment.",
}

# The places of hub.py that were converted to a code, by the function that holds each: the scan of 16 November 2026
# (an `ast` search of every route of the owner API) and the seven reads of the phone that it did not list. A place
# keeps its code: a place that moves to another code, or loses it, fails here. A lane may add codes to these functions.
SITES = {
    'add_server_agent': {'profile_unread': 1, 'team_changed': 1},
    'add_server_refusal': {'no_such_server': 1, 'server_no_service': 1, 'server_silent': 1},
    'BUSY_SAID': {'hub_busy': 1},     # the body of each 503 of a busy hub, a constant of the hub's top level (R11)
    'answer_secret': {'command_reused_message': 1, 'request_answered': 1, 'request_unknown_ended': 1,
                      'secret_value_asked': 1},
    'attachment_check': {'login_as_file': 1},
    'backup_packed': {'copy_over_format': 1},
    'command_run': {'command_interrupted': 1, 'command_reused': 1, 'hub_changed_sending': 1, 'login_as_text': 1},
    'copy_fits': {'copy_no_room': 1, 'copy_over_format': 1},
    'enroll_new_device': {'not_owner_device_no_code': 1},
    'google_file_refusal': {'google_file_key': 1, 'google_file_lost': 1, 'google_file_mode': 1,
                            'google_file_unreadable': 1},
    'google_folder_found': {'drive_folder_account': 1, 'drive_folder_file': 1, 'drive_folder_google': 1,
                            'drive_folder_unseen': 1},
    'google_folder_id': {'drive_folder_link': 1},
    'grant_server': {'no_such_agent': 1},
    'join_server': {'server_name_kept': 1},       # a server named door (C49)
    'key_swap_entry': {'no_such_server': 1},      # Part B of the key swap: the 404 of both of its routes
    'key_hold_index': {'profile_unread': 1},       # a key's table site (save_secret, save_secrets)
    'knowledge_add': {'revision_unreadable': 1},
    'knowledge_content': {'login_as_text': 1},
    'knowledge_delete': {'profile_unread': 1, 'revision_unreadable': 1},
    'knowledge_replace': {'revision_unreadable': 1},
    'known_login': {'profile_unread': 1, 'revision_unreadable': 1},  # the made login's report
    'mcp_name_field': {'mcp_url_replaced': 1},
    'mcp_package_lookup': {'package_no_record': 1, 'package_no_version': 1, 'package_none_old': 1,
                           'package_record_large': 1, 'package_registry_away': 1, 'package_too_new': 1,
                           'package_too_new_older': 1, 'package_unknown': 1, 'package_unread': 1},
    'mcp_registry_find': {'mcp_registry_away': 1, 'mcp_registry_no_list': 1},
    'message_about_held': {'about_unreadable': 1},         # phone_submit's check, before a gift too
    'message_gifts': {'hub_changed_sending': 1},           # a gift of a stale client commits nothing
    'move_agent': {'no_such_agent': 1, 'no_such_server': 1, 'team_changed': 1},
    # F1 P7 of the owner's feedback (22 November 2026): the move's checks went into one function with the read of
    # where an agent can move
    'move_findings': {'agent_mid_turn': 1, 'agent_open_signin': 1, 'server_no_service': 1, 'server_silent': 1},
    'need_give_press': {'request_answered': 1},  # the lane "Give on a card": a Give whose agent left the fleet
    'need_step_answer': {'steps_newest_app': 1},  # an older app's press on a card with steps (UI-API.md 1.404)
    'need_teams': {'teams_off': 1, 'teams_part_missing': 1},     # a Teams part (teams-design-1, 3.8)
    'new_invite_code': {'agent_no_telegram_bot': 1, 'bot_name_unknown': 1, 'bot_not_confirmed': 1,
                        'invite_from_tool': 1, 'no_such_person': 1, 'person_blocked': 1,
                        'person_handles_most': 1},     # a person's Telegram invite
    'older_read': {'hub_changed': 1},              # GET /ui/tasks/older (owner API 1.254)
    'owner_catalog': {'knowledge_unread': 1},
    'owner_file_unread': {'knowledge_unread': 1},
    'person_add_rows': {'people_most': 1},         # a new person: POST /ui/people, and the join wire's let-in
    'person_handle_free': {'handle_owner': 1, 'handle_taken': 1},
    'person_remove': {'no_such_person': 1},
    'phone_chat': {'hub_changed': 1, 'no_such_agent': 1},
    'phone_ended': {'hub_changed': 1},
    'phone_knowledge': {'hub_changed': 1, 'knowledge_unread': 1},
    'phone_mobile': {'hub_changed': 1},
    'phone_submit_once': {'card_words_from_tool': 1, 'command_reused_content': 2,
                          'hub_changed_sending': 1, 'login_as_text': 3,
                          'request_answered': 1, 'request_unknown': 1, 'signature_unchecked': 1},
    'phone_task': {'hub_changed': 1, 'no_such_task': 1},
    'prepare_server_agent': {'no_such_agent': 1, 'no_such_server': 1, 'server_no_service': 1, 'server_silent': 1},
    'profile_unknown_file': {'knowledge_unread': 1},
    'records_packed': {'copy_over_format': 1},     # a packed copy: its zip has no room for the records' packed member
    'refresh_page': {'knowledge_unread': 1},
    'remove_agent': {'chat_account_from_tool': 1, 'no_such_agent': 1, 'team_changed': 1},
    'remove_server': {'no_such_server': 1, 'team_changed': 1},
    'removed_files': {'profile_unread': 1, 'revision_unreadable': 1},     # a removal waits for its files' read
    'rename_agent': {'agent_open_signin': 1, 'no_such_agent': 1, 'profile_unread': 2, 'revision_unreadable': 2,
                     'server_silent': 1, 'team_changed': 1},
    'restore_room': {'restore_no_room': 1},
    'restore_settled': {'command_reused': 1},
    'save_access': {'team_changed': 1},
    'save_agent_settings': {'no_such_agent': 1, 'team_changed': 1},
    # build plan 04, S3 (UI-API.md 1.218)
    'browser_rule': {'browser_shell_off': 1, 'browser_server': 1}, 'browser_box_refusal': {'browser_server': 1},
    'browser_move_refusal': {'browser_no_place': 1, 'browser_room_unknown': 1, 'browser_shell_off': 1},
    # build plan 04, S6 (UI-API.md 1.225)
    'takeover_open': {'takeover_closed': 2, 'takeover_no_screen': 1, 'takeover_late': 1, 'takeover_no_browser': 1,
                      'takeover_provider': 1, 'takeover_screen_failed': 1},
    'save_grant': {'no_such_agent': 1},
    'save_integration': {'team_changed': 1},
    'save_lines': {'team_changed_lines': 1},
    'save_login': {'profile_unread': 1},           # the delete guard: a profile that git does not give now
    'save_profile': {'profile_unread': 1, 'revision_unreadable': 1},
    'masked_profile_refusal': {'masked_profile_protected': 1},   # SPEC-V34 3.A1.3
    'resource_level_refusal': {'repo_vendor': 1},
    'save_runtime': {'no_such_agent': 1, 'team_changed': 1},
    'save_secret': {'secret_app_setting': 1},       # a new value of an app's setting on a host (UI-API.md 1.295)
    'save_team_entry': {'team_changed': 1},
    'save_vault': {'no_such_agent': 1, 'team_changed': 1},
    'save_vault_create': {'no_such_agent': 1, 'team_changed': 1},
    'server_key_swap': {'team_changed': 1},
    'set_shape': {'team_changed': 1},
    'skill_remove': {'revision_unreadable': 1},
    'start_machine_login': {'no_such_agent': 1},
    'start_release_work': {'update_waits_for_copy': 1},
    'take_resource': {'no_such_agent': 1},
    'task_artifacts': {'login_not_shown': 2},
    'task_control_act': {'no_such_task': 1},
    'task_steer_act': {'no_such_task': 1},
    'ui_agent_messages': {'hub_changed': 1},
    'ui_artifacts': {'hub_changed': 1, 'no_such_task': 1},
    'ui_attachment_file': {'hub_changed': 1},
    'ui_attachment_upload': {'command_reused_file': 1, 'hub_changed_sending': 1},
    'ui_backlog': {'hub_changed': 1, 'no_such_agent': 1},
    'ui_backup': {'hub_changed': 1},
    'ui_capacity': {'hub_changed': 1},
    'ui_chat_apps': {'hub_changed': 1},
    'ui_chat_link_state': {'hub_changed': 1, 'whatsapp_from_tool': 1},
    'ui_chat_token': {'token_bot_account': 1, 'token_from_tool': 1, 'token_seen': 1},
    # a bind of an outside identity from a hand that is not the owner's own (UI-API.md 1.395)
    'save_chat_app': {'chat_account_from_tool': 1}, 'ui_chat_link': {'whatsapp_from_tool': 1},
    'new_link_code': {'bot_not_confirmed': 1}, 'team_press_hand': {'chat_account_from_tool': 1},
    'ui_role': {'role_from_tool': 1},
    'ui_checks': {'hub_changed': 1},
    'ui_connect': {'hub_changed': 1},
    'ui_conversation': {'hub_changed': 1},
    'ui_conversations': {'hub_changed': 1},
    'ui_costs': {'hub_changed': 1},
    'ui_diagnostics': {'hub_changed': 1},
    'ui_door': {'hub_changed': 1},
    'ui_events': {'hub_changed': 1, 'no_such_task': 1},
    'ui_github_repos': {'hub_changed': 1},
    'ui_google_connect': {'google_no_client': 1, 'google_no_secret': 1},
    'ui_google_finish': {'connect_stale': 1, 'google_refused': 1, 'google_revoked_during': 1},
    'ui_goal': {'hub_changed': 1},
    'ui_health': {'hub_changed': 1},
    'ui_history': {'hub_changed': 1},
    'ui_machine_check': {'no_such_agent': 1},
    'ui_machine_manager': {'no_such_agent': 1},
    'ui_machine_update': {'no_such_agent': 1, 'revision_unreadable': 1},
    'ui_machines': {'hub_changed': 1},
    'ui_mcp_check': {'login_as_text': 1},
    'ui_mcp_connect': {'mcp_no_endpoints': 1},
    'ui_mcp_finish': {'connect_stale': 1, 'mcp_token_refused': 1},
    'ui_memory': {'hub_changed': 1, 'no_such_agent': 1},
    'ui_needs_read': {'hub_changed': 1, 'no_such_need': 1},
    'need_detail_read': {'card_changed': 1},
    'ui_notes': {'hub_changed': 1, 'no_such_agent': 1},
    'ui_owner_device_recovery_read': {'hub_changed': 1},
    'ui_owner_devices': {'hub_changed': 1},
    'ui_owner_enroll': {'not_owner_device': 1},
    'ui_people': {'hub_changed': 1},
    'ui_person': {'handle_from_tool': 1, 'no_such_person': 1, 'role_from_tool': 1, 'unblock_from_tool': 1},
    'ui_people_code': {'owner_code_from_tool': 1},      # an owner link code from a hand that is not the owner's
    'ui_person_handles': {'handle_from_tool': 1, 'no_such_person': 1, 'person_handles_most': 1},
    'ui_profile_save': {'no_such_agent': 1},
    'ui_profiles': {'hub_changed': 1, 'no_such_agent': 1, 'profile_unread': 1, 'revision_unreadable': 1},
    'ui_releases': {'hub_changed': 1},
    'ui_resources': {'hub_changed': 1},
    'ui_responsibilities': {'hub_changed': 1},
    'ui_responsibility': {'hub_changed': 1},
    'ui_restore': {'hub_changed_sending': 1},
    'ui_roles': {'hub_changed': 1},
    'ui_secret_salts': {'hub_changed': 1},
    'ui_secret_same': {'hub_changed': 1},
    'ui_servers': {'hub_changed': 1},
    'ui_settings': {'hub_changed': 1},
    'ui_skills': {'hub_changed': 1, 'no_such_agent': 1},
    'ui_standing': {'hub_changed': 1, 'no_such_agent': 1},
    'ui_team': {'hub_changed': 1},
    'ui_trigger': {'hub_changed': 1},
    'trigger_reason_slice': {'run_changed': 1},       # SPEC-V34 3.A4.4
    # SPEC-V34 Release B: a cursor of another generation, and a slice whose digest names an item that changed
    'chat_read': {'hub_changed': 1}, 'chat_item_slice': {'message_changed': 1},       # B3.5
    'event_slice': {'event_changed': 1},                                              # B3.4
    'history_cursor_page': {'hub_changed': 1}, 'history_ref_page': {'hub_changed': 1},
    'history_record_slice': {'history_changed': 1},                                   # B4.2
    'ui_triggers': {'hub_changed': 1},
    'ui_vault': {'hub_changed': 1},
    'ui_wait': {'hub_changed': 1},
    'vendor_repo_check': {'repo_vendor': 1},
}
# The one place that writes a sentence of the table and has no code yet: a registered login that a batch of the secrets
# import refuses, which is an entry's `error` in an answer that succeeded, and no refusal of the whole command.
LEFT = {"You can't send saved sign-in details as text.": 1}
# The codes that a Teams part raises in its own file (teams-design-1, 3.8: "A part's other refusals are its own"), by
# the part's feature. That file is not published, so no place of the hub names them; the part's own test holds each one
# to the place that raises it (test_teams_<feature>.py). The apps know them as the client side of the part.
PART_CODES = {"role_sets_contacts_off": "role_sets", "role_no_set": "role_sets",
              **{code: "person_links" for code in ("join_no_code", "join_two", "join_file", "link_no_agent",
                                                   "link_active", "link_channel", "link_file", "link_from_tool",
                                                   "link_key", "link_most")}}
# The codes that a release raised and that no place raises any more. Each stays in the table with its English, because
# a hub of an older release still sends it and each app holds its own words for it. browser_no_room: the move's one
# code until 20 November 2026, when its two cases got their own (browser_no_place, browser_room_unknown).
RETIRED = {"browser_no_room"}
# The names that a call's own parameters use, which a hole cannot take
RESERVED = {"code", "names", "table", "extra", "status", "message", "self", "cls"}

NO_NAME = {"code": "hub_changed", "names": None}


def source():
    """The hub's whole source (each file of the package hub/), parsed as one module."""
    return ast.parse(hub_source(KIT))


def sentence(node):
    """The words of a string or an f-string of the code, with {S} where a value goes, or None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{S}" for v in node.values)
    return None


class Calls(ast.NodeVisitor):
    """Each call in the hub that gives a refusal its code, with the function that holds it (the outermost one, as the
    scan of the owner API's routes names it): (function, code or None, names or None, line, how). `code` None: the
    call gives a code that is not a text in the source."""

    def __init__(self):
        self.functions, self.found = [], []

    def visit_FunctionDef(self, node):
        self.functions.append(node.name)
        self.generic_visit(node)
        self.functions.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node):
        """A constant of the hub's top level whose value names a code (BUSY_SAID): the name that it binds holds the
        place, as a function's name holds the places inside it."""
        top = not self.functions and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
        if top:
            self.functions.append(node.targets[0].id)
        self.generic_visit(node)
        if top:
            self.functions.pop()

    def visit_Call(self, node):
        function, keywords = node.func, {k.arg: k.value for k in node.keywords}
        holder = self.functions[0] if self.functions else None
        if isinstance(function, ast.Name) and function.id in ("Refusal", "Conflict", "ArtifactError") \
                and "code" in keywords:
            names = keywords.get("names")
            self.add(holder, keywords["code"], None if names is None else (
                sorted(k.value for k in names.keys if isinstance(k, ast.Constant)) if isinstance(names, ast.Dict)
                and all(isinstance(k, ast.Constant) for k in names.keys) else "?"), node, "class")
            if node.args[1:] or "message" in keywords:
                self.add(holder, ast.Constant(None), None, node, "a message and a code together")
        elif isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name) \
                and function.value.id == "refusal_words" and function.attr in ("answer", "Coded") \
                or isinstance(function, ast.Name) and function.id == "Coded":
            code = node.args[0] if node.args else keywords.get("code")
            self.add(holder, code, sorted(k.arg for k in node.keywords if k.arg != "code") if not any(
                k.arg is None for k in node.keywords) else "?", node, "helper")
        self.generic_visit(node)

    def add(self, holder, code, names, node, how):
        self.found.append((holder, code.value if isinstance(code, ast.Constant) and isinstance(code.value, str)
                           else None, names, node.lineno, how))


def coded_places():
    """The places of each file of the hub package, with their line as `<file>:<line>` of that file."""
    found = []
    for path in hub_code_files(KIT):
        calls = Calls()
        with open(path, encoding="utf-8") as f:
            calls.visit(ast.parse(f.read()))
        where = os.path.relpath(path, KIT)
        found += [(holder, code, names, f"{where}:{line}", how) for holder, code, names, line, how in calls.found]
    return found


class Table(unittest.TestCase):
    def test_a_code_has_small_letters_digits_and_underscores(self):
        for code in WORDS:
            self.assertTrue(CODE.fullmatch(code), code)

    def test_the_table_gives_the_old_english_word_for_word(self):
        self.assertEqual(WORDS, OLD)

    def test_one_code_for_each_sentence_and_one_sentence_for_each_code(self):
        self.assertEqual(len(set(WORDS.values())), len(WORDS), "two codes for one sentence")

    def test_a_hole_is_a_plain_name_that_no_parameter_uses(self):
        for code, text in WORDS.items():
            for literal, field, spec, conversion in string.Formatter().parse(text):
                if field is None:
                    continue
                self.assertTrue(HOLE.fullmatch(field), (code, field))
                self.assertEqual((spec, conversion), ("", None), (code, field))
                self.assertNotIn(field, RESERVED, code)

    def test_holes_come_in_order_of_first_use(self):
        self.assertEqual(holes("{b} and {a} and {b}"), ("b", "a"))
        self.assertEqual(holes("no hole"), ())
        self.assertEqual(holes(WORDS["server_silent"]), ("server",))

    def test_no_code_of_the_table_is_a_code_of_the_account_words(self):
        """The account words (hub.ACCOUNT_WORDS) are a table of their own until a later slice moves them in: a code
        that both hold would mean two sentences."""
        self.assertEqual(set(WORDS) & set(hub.ACCOUNT_WORDS), set())

    def test_the_english_keeps_no_control_character_but_a_line_feed_between_paragraphs(self):
        """A sentence of more than one paragraph has a blank line between them (the plain words of 20 December 2026):
        a line feed, and no other control character, no space at either end and no three line feeds in a row."""
        for code, text in WORDS.items():
            self.assertEqual(text, text.strip(), code)
            self.assertFalse(any(ord(c) < 32 and c != "\n" for c in text), code)
            self.assertNotIn("\n\n\n", text, code)
        self.assertFalse(any(ord(c) < 32 for c in WORDS["hub_changed"]))

    def test_the_paid_product_is_named_founderizer_business(self):
        """The paid product is "Founderizer Business" in every refusal's words; its internal ids (the code teams_off,
        plan "teams") stay as they were."""
        for code, text in WORDS.items():
            self.assertNotIn("Founderizer for Teams", text, code)
        self.assertIn("Founderizer Business", WORDS["teams_off"])
        self.assertIn("Founderizer Business", WORDS["teams_part_missing"])


class Names(unittest.TestCase):
    def test_the_words_hold_each_name_as_it_is_given(self):
        self.assertEqual(words("server_silent", {"server": "app-1"}),
                         "app-1 hasn't checked in for 10 minutes. Make sure it's on.")
        self.assertEqual(words("no_such_agent"), "Couldn't find this agent.")
        self.assertEqual(words("agent_mid_turn", {"agent": "Customer Support"}),
                         "Customer Support is working right now. Move the agent when it finishes.")

    def test_a_name_that_is_missing_or_a_code_that_is_unknown_is_a_mistake_of_the_code(self):
        with self.assertRaises(KeyError):
            words("server_silent")
        with self.assertRaises(KeyError):
            words("not_a_code")

    def test_a_name_is_a_text_of_200_characters_at_most_or_a_whole_number(self):
        long = "x" * 300
        self.assertEqual(shown({"a": "short", "n": 3, "t": True, "none": None, "long": long}),
                         {"a": "short", "n": 3, "t": "True", "none": "None", "long": "x" * 199 + "…"})
        self.assertEqual(len(shown({"long": long})["long"]), 200)
        self.assertEqual(shown({"exact": "y" * 200}), {"exact": "y" * 200})

    def test_the_words_keep_the_whole_name_when_the_name_is_cut(self):
        long = "x" * 300
        e = hub.Refusal(409, code="server_silent", names={"server": long})
        self.assertEqual(str(e), long + " hasn't checked in for 10 minutes. Make sure it's on.")
        self.assertEqual(refusal_body(e)["names"], {"server": "x" * 199 + "…"})

    def test_a_number_stays_a_number_in_the_answer_and_a_digit_in_the_words(self):
        with patch.dict(refusal_words.WORDS, {"a_count": "{count} of them"}):
            body = answer("a_count", count=3)
        self.assertEqual(body, {"code": "a_count", "names": {"count": 3}, "error": "3 of them"})


class Exceptions(unittest.TestCase):
    def test_a_refusal_with_names_answers_its_code_and_its_names(self):
        e = hub.Refusal(409, code="server_silent", names={"server": "app-1"})
        self.assertEqual((e.status, str(e)), (409, "app-1 hasn't checked in for 10 minutes. Make sure it's on."))
        self.assertEqual(refusal_body(e), {"code": "server_silent", "names": {"server": "app-1"},
                                           "error": "app-1 hasn't checked in for 10 minutes. Make sure it's on."})

    def test_a_refusal_with_no_name_has_no_names(self):
        e = hub.Refusal(404, code="no_such_agent")
        self.assertEqual(refusal_body(e), {"code": "no_such_agent", "error": "Couldn't find this agent."})
        self.assertNotIn("names", e.extra)

    def test_a_conflict_gives_its_current_value_beside_its_code(self):
        e = hub.Conflict(code="team_changed", sha256="abc")
        self.assertIsInstance(e, hub.Refusal)
        self.assertEqual((e.status, str(e)), (409, "Your team settings have changed. Refresh to see the latest "
                                                   "settings."))
        self.assertEqual(refusal_body(e), {"sha256": "abc", "code": "team_changed",
                                           "error": "Your team settings have changed. Refresh to see the latest "
                                                    "settings."})

    def test_an_artifact_error_takes_a_code_and_stays_no_refusal(self):
        e = hub.ArtifactError(422, code="login_not_shown")
        self.assertNotIsInstance(e, hub.Refusal)
        self.assertEqual(refusal_body(e), {"code": "login_not_shown", "error": "You can't view saved sign-in "
                                                                               "details as text."})

    def test_a_refusal_with_no_code_answers_error_alone_as_before(self):
        plain = hub.Refusal(409, "the words of a place that no person meets")
        self.assertFalse(hasattr(plain, "extra"))
        self.assertEqual(refusal_body(plain), {"error": "the words of a place that no person meets"})
        self.assertEqual(refusal_body(hub.Conflict("a plain conflict", open_tasks=["T-1"])),
                         {"open_tasks": ["T-1"], "error": "a plain conflict"})
        self.assertEqual(refusal_body(hub.Conflict("a conflict with nothing")), {"error": "a conflict with nothing"})
        self.assertEqual(refusal_body(ValueError("a check")), {"error": "a check"})
        self.assertEqual(refusal_body(hub.ToolError("a tool's words")), {"error": "a tool's words"})

    def test_a_refusal_why_keeps_its_why(self):
        e = hub.refusal_why("shared", ["a", "b"])
        self.assertEqual(refusal_body(e), {"why": ["a", "b"], "error": "shared"})

    def test_a_coded_check_is_a_value_error_with_its_code_and_names(self):
        e = Coded("agent_open_signin", agent="Developer")
        self.assertIsInstance(e, ValueError)
        self.assertEqual((e.code, e.names), ("agent_open_signin", {"agent": "Developer"}))
        self.assertEqual(refusal_body(e), {
            "code": "agent_open_signin", "names": {"agent": "Developer"},
            "error": "Sign-in is already in progress for Developer. Finish signing in or wait for the request to "
                     "expire. Then try again."})
        self.assertEqual(refusal_body(Coded("no_such_task")), {"code": "no_such_task", "error": "Couldn't find this task."})

    def test_a_refusal_needs_its_words_or_its_code(self):
        with self.assertRaises(KeyError):
            hub.Refusal(404)

    def test_the_account_refusal_answers_the_bytes_that_it_answered_before(self):
        """account_refusal is the same constructor now (the AI providers lane, decision D7). Its answers, with and
        without names and with an extra field, are what the old lines gave: `names` is there when it is empty."""
        def before(status, code, extra=None, **names):
            e = hub.Refusal(status, hub.ACCOUNT_WORDS[code].format(**names))
            e.extra = dict(extra or {}, code=code, names=names)
            return e
        for status, code, extra, names in (
                (409, "kind_kept", None, {}), (409, "in_use", {"agents": ["gem-1", "gem-2"]}, {}),
                (409, "mac", None, {"server": "app-1", "provider": "Gemini"}), (409, "older", None, {"server": "app-2"}),
                (400, "open", None, {"server": "app-3"}),
                (409, "change", None, {"agent": "Developer", "provider": "Claude"})):
            new, old = hub.account_refusal(status, code, extra, **names), before(status, code, extra, **names)
            self.assertEqual((new.status, str(new), new.extra), (old.status, str(old), old.extra), code)
            self.assertEqual(json.dumps(refusal_body(new)), json.dumps(refusal_body(old)), code)
            self.assertEqual(list(refusal_body(new)), list(refusal_body(old)), code)


class Places(unittest.TestCase):
    """The places of the hub that name a code."""

    @classmethod
    def setUpClass(cls):
        cls.places = coded_places()

    def test_each_code_that_a_place_names_is_in_the_table_and_its_names_fill_the_holes_exactly(self):
        self.assertGreaterEqual(len(self.places), 135)
        for holder, code, names, line, how in self.places:
            where = f"{line} in {holder}"
            self.assertNotEqual(how, "a message and a code together", f"{where}: the words come from the table")
            self.assertIsNotNone(code, f"{where}: a code is a text in the source, so that this test can read it")
            self.assertIn(code, WORDS, where)
            self.assertNotEqual(names, "?", f"{where}: the names are written out, one key each")
            self.assertEqual(sorted(holes(WORDS[code])), names or [], f"{where}: the names of {code}")

    def test_each_converted_place_still_has_its_code(self):
        found = {}
        for holder, code, _, _, _ in self.places:
            found.setdefault(holder, {}).setdefault(code, 0)
            found[holder][code] += 1
        lost = [f"{function}: {code} {count} (now {found.get(function, {}).get(code, 0)})"
                for function, codes in sorted(SITES.items()) for code, count in sorted(codes.items())
                if found.get(function, {}).get(code, 0) < count]
        self.assertEqual(lost, [])
        self.assertEqual(sum(sum(codes.values()) for codes in SITES.values()), 261)

    def test_the_english_of_a_sentence_of_the_table_is_written_nowhere_else_in_hub_py(self):
        """One code for each sentence: a place that writes the sentence by hand again has no code. A new place of one
        of these sentences gets its code from the table, so the sentence is in one file."""
        sentences = {re.sub(r"\{\w+\}", "{S}", text): code for code, text in WORDS.items()}
        found = {}
        for node in ast.walk(source()):
            text = sentence(node)
            if text in sentences:
                found[text] = found.get(text, 0) + 1
        self.assertEqual(found, LEFT)

    def test_each_code_of_the_table_is_named_by_a_place(self):
        """A code is added in the commit that raises it: a code that no place names says something that the hub
        never says, and the apps would carry words for it. A code that a release raised stays when its place goes
        (RETIRED), and a place never takes one of those again: its sentence was given for the old case."""
        used = {code for _, code, _, _, _ in self.places}
        self.assertEqual(set(WORDS) - used - set(PART_CODES), RETIRED)
        # and a Teams part's own code is in the table, of a part that Core calls, and Core never raises it itself
        self.assertLessEqual(set(PART_CODES), set(WORDS))
        self.assertLessEqual(set(PART_CODES.values()), set(hub.TEAMS_CALLS))
        self.assertEqual(used & set(PART_CODES), set())

    def test_each_converted_error_is_the_old_text(self):
        """For each code, the text that a place gives is the old English with its names put in."""
        for code, old in OLD.items():
            names = {name: f"<{name}>" for name in holes(old)}
            self.assertEqual(words(code, names), old.format(**names), code)
            self.assertEqual(str(hub.Refusal(409, code=code, names=names or None)), old.format(**names), code)
            self.assertEqual(answer(code, **names)["error"], old.format(**names), code)

    def test_the_plumbing_has_no_line_that_drops_the_fields_of_an_exception(self):
        text = hub_source(KIT)
        self.assertNotIn('{"error": str(e)}', text)
        self.assertNotIn('dict(getattr(e, "extra", {}), error=str(e))', text)


class Paths(unittest.TestCase):
    """The three ways that an exception reaches an answer: command_run, the `read` of ui_command, and a route that
    writes `self.json(e.status, refusal_body(e))`. Each carries the code and the names, and a refusal with no code
    answers `error` alone."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="fleet-refusal-paths-")
        self.addCleanup(folder.cleanup)
        own_files(self, folder.name)        # a handler of a test reads no file of the machine (test_ui_api.OwnFiles)
        self.before = hub.DB, hub.TEAM
        hub.DB = quick(sqlite3.connect(":memory:", check_same_thread=False))
        hub.DB.row_factory = sqlite3.Row
        hub.DB.executescript(hub.SCHEMA)
        hub.migrate()
        hub.TEAM = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2"},
                    "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []}}}
        hub.kv_set("db_id", "test-generation")
        self.addCleanup(self.restore)
        self.said = []

    def restore(self):
        hub.DB.close()
        hub.DB, hub.TEAM = self.before

    def run_command(self, act, db="test-generation"):
        return hub.command_run("tasks/T-1/control", str(uuid.uuid4()), "refusal-test", db, {"x": 1}, act)

    def handler(self, form=None):
        handler = hub.Handler.__new__(hub.Handler)
        handler.headers = {"Content-Type": "application/json", "X-Fleet-Client": "refusal-test"}
        handler.ui_allowed = lambda: True
        handler.body = lambda: b"{}"
        handler.form = lambda: dict({"request_id": str(uuid.uuid4()), "db": "test-generation"}, **(form or {}))
        handler.json = lambda code, body, headers=None: self.said.append((code, body))
        return handler

    def test_command_run_carries_the_code_and_the_names_of_a_refusal_of_the_act(self):
        def act(body):
            raise hub.Refusal(409, code="server_silent", names={"server": "app-1"})
        self.assertEqual(self.run_command(act), (409, {
            "code": "server_silent", "names": {"server": "app-1"},
            "error": "app-1 hasn't checked in for 10 minutes. Make sure it's on."}))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM ui_controls")["n"], 0, "a refused command leaves no record")

    def test_command_run_carries_the_current_value_of_a_conflict_with_its_code(self):
        def act(body):
            raise hub.Conflict(code="team_changed", sha256="abc")
        self.assertEqual(self.run_command(act), (409, {"sha256": "abc", "code": "team_changed",
                                                       "error": "Your team settings have changed. Refresh to see "
                                                                "the latest settings."}))

    def test_command_run_answers_error_alone_for_a_refusal_with_no_code(self):
        def act(body):
            raise hub.Refusal(409, "plain words")
        self.assertEqual(self.run_command(act), (409, {"error": "plain words"}))

    def test_command_run_codes_its_own_refusals(self):
        self.assertEqual(self.run_command(lambda body: {}, db="an older generation"), (409, {
            "code": "hub_changed_sending", "error": "Something changed in Founderizer. Refresh before sending."}))

    def test_command_run_codes_the_claim_that_it_found_open(self):
        request_id = str(uuid.uuid4())
        hub.q("INSERT INTO ui_controls(request_id,route,body,client,created,result) VALUES(?,?,?,?,?,'')",
              (request_id, "tasks/T-1/control", json.dumps({"x": 1}, sort_keys=True), "refusal-test", hub.now()))
        self.assertEqual(hub.command_run("tasks/T-1/control", request_id, "refusal-test", "test-generation", {"x": 1},
                                         lambda body: {}),
                         (409, {"code": "command_interrupted", "error": WORDS["command_interrupted"]}))
        self.assertEqual(hub.command_run("tasks/T-2/control", request_id, "refusal-test", "test-generation", {"x": 1},
                                         lambda body: {}),
                         (409, {"code": "command_reused", "error": "Founderizer already used this reference for a "
                                                                   "different action."}))

    def test_the_read_of_ui_command_carries_the_code_and_the_names_of_a_coded_check(self):
        def read(data):
            raise Coded("agent_open_signin", agent="Developer")
        handler = self.handler()
        handler.ui_command("tasks/T-1/control", read, lambda body: {})
        self.assertEqual(self.said, [(400, {
            "code": "agent_open_signin", "names": {"agent": "Developer"},
            "error": "Sign-in is already in progress for Developer. Finish signing in or wait for the request to "
                     "expire. Then try again."})])

    def test_the_read_of_ui_command_carries_the_code_of_a_coded_refusal(self):
        def read(data):
            raise hub.Refusal(404, code="no_such_task")
        self.handler().ui_command("tasks/T-1/control", read, lambda body: {})
        self.assertEqual(self.said, [(404, {"code": "no_such_task", "error": "Couldn't find this task."})])

    def test_the_read_of_ui_command_answers_error_alone_for_a_check_with_no_code(self):
        def read(data):
            raise ValueError("note must be text")
        self.handler().ui_command("tasks/T-1/control", read, lambda body: {})
        self.assertEqual(self.said, [(400, {"error": "note must be text"})])

    def test_a_route_that_writes_the_exception_carries_its_code_and_its_names(self):
        def act():
            raise hub.Refusal(409, code="server_no_service", names={"server": "app-2"})
        self.handler().door_route(act)
        self.assertEqual(self.said, [(409, {
            "code": "server_no_service", "names": {"server": "app-2"},
            "error": "Founderizer can't manage app-2 because this server was connected without a connection code."})])

    def test_a_route_that_writes_the_exception_answers_error_alone_for_a_refusal_with_no_code(self):
        def act():
            raise hub.Refusal(403, "plain words")
        self.handler().door_route(act)
        self.assertEqual(self.said, [(403, {"error": "plain words"})])

    def test_the_phones_reads_carry_a_code(self):
        self.assertEqual(hub.phone_task("T-9", {"db": "test-generation"})[:2],
                         (404, {"code": "no_such_task", "error": "Couldn't find this task."}))
        self.assertEqual(hub.phone_task("T-9", {"db": "an older generation"})[:2],
                         (409, {"code": "hub_changed", "error": "Something changed in Founderizer. Refresh and try "
                                                                "again."}))
        self.assertEqual(hub.phone_chat("nobody", {})[:2], (404, {"code": "no_such_agent", "error": "Couldn't find this agent."}))
        self.assertEqual(hub.phone_ended({"db": "an older generation"})[:2],
                         (409, {"code": "hub_changed", "error": "Something changed in Founderizer. Refresh and try "
                                                                "again."}))


def load_tests(loader, _tests, _pattern):
    """OwnerAPI is imported, and its own tests belong to test_ui_api: this file runs the ones of its own class."""
    suite = unittest.TestSuite()
    for case in (Table, Names, Exceptions, Places, Paths):
        suite.addTests(loader.loadTestsFromTestCase(case))
    suite.addTests(OnTheHub(name) for name in OnTheHub.__dict__ if name.startswith("test_"))
    return suite


class OnTheHub(OwnerAPI):
    """The real server, so that the answer's bytes are the ones that an app reads."""

    def test_a_stale_generation_answers_its_code_and_the_english_beside_it(self):
        status, body = self.request("/ui/servers?db=an-older-generation")
        self.assertEqual((status, body), (409, {"code": "hub_changed", "error": "Something changed in Founderizer. "
                                                                                "Refresh and try again."}))

    def test_a_command_for_a_task_that_is_not_there_answers_its_code(self):
        status, body = self.request("/ui/tasks/99/control", self.command(action="pause"))
        self.assertEqual((status, body), (404, {"code": "no_such_task", "error": "Couldn't find this task."}))

    def test_a_note_of_an_agent_that_is_not_there_answers_its_code(self):
        status, body = self.request("/ui/notes/nobody?db=test-generation")
        self.assertEqual((status, body), (404, {"code": "no_such_agent", "error": "Couldn't find this agent."}))


if __name__ == "__main__":
    unittest.main()
