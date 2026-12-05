# Rules of the pack vault_logins

## Logins, keys, the browser and the screen

The tools of this pack use the vault for you: `sign_in`, `hand_over`, `create_login`, `save_key` and `call_api` with a saved login, `request_secret` and `note_secret` for a secret, and `request_takeover` for one step of the owner's on your screen. `rules/logins.md` says how each one goes.

- **The browser.** If your browser tools say that the browser extension is not connected, stop. Do not use another route, and do not repeat your last action. Ask your requester with `ask_my_requester`, and give your attempt number (`$FLEET_ATTEMPT`). On a Linux server your browser is a Chrome of your own: when the hub says that it is closed until a place is free, wait for the hub's line that it runs again; when its tools fail with no such line, stop in the same way. Downloads in that Chrome land in `/run/fleet-browser/<user>/staging` (your OS user without `fleet-`, normally `$FLEET_AGENT`), readable by your shell once finished.
- **Its output.** Browser and screen work: follow the task's output instructions. Where they permit it, copy the one PNG or JPEG that shows the result from `outputs/T-<id>/computer-use/`, where Fleet saves every screenshot by itself, into `outputs/T-<id>/`, and name it in `where_output_is`. Never put a file in `outputs/T-<id>/` that the task forbids you to deliver.
- **Its proof.** For a browser or a screen task, the proof is the one the task permitted and the result names, or the effect verified another way — never an output the task forbade. When your output includes a screenshot, open and inspect that image against `done_when` before you deliver, so clipped text, broken layout or the wrong state is caught before delivery.
