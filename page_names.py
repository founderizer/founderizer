"""The one name rule of an agent artifact's files: what each part of a path in pages/<name>/ may be called.

The hub (page_path_valid: the files of a version, and the members of a backup copy), the helper that sends an
artifact's files (fleet.collect_page) and, later, lifecycle's cleanup of pages/ each read it here; it imports nothing
of the hub, so that each of them can load it. app/vectors/page-box.json (`names`) holds the same rule for the apps:
app/vectors/makers/page_box.py writes it from this module, and the Mac app's check of a copy
(FleetRestore.Manifest.isPageMember) is tested against that file. A name that a later ruling adds is one line here; the
maker writes the file again, and the Mac app's test fails until its copy has it too.

A part is 1 to 120 ASCII letters, digits, ".", "_" and "-", with no "." first or last (Windows drops a last "." when it
writes a name, so "gulpfile.js./index.js" would be gulpfile.js/index.js on its disk; no part holds a space), and the
text before its first "." is no Windows device name (DEVICES: con, nul, com1 and the rest, in any case). A path is at
most 200 characters and 6 parts, and a file's name ends in one of EXTENSIONS, as written. The extension list is the
closed part of the rule: of what a tool reads as code or as commands, only names in .js and .json pass it. So no part,
a file or a folder, at any depth and in any case of its letters, is one of REFUSED_NAMES or ends in one of
REFUSED_ENDINGS (Door's rulings of 3 December 2026 on the names in pages/): the files from which a tool that a session
runs in the folder takes code or commands by default (npm, node, deno, composer, gulp, grunt, a build tool's or a test
runner's config, a deploy tool's), the files of an AI runtime's instructions and settings, which a later session that
works in the folder reads as its rules (each first part of door_targets.NEVER_PATHS but the door's own two, which
test_page_store holds), and the names from which a deploy takes server code (_worker.js, middleware.js). Most
instruction files start with a dot or end in .md, which the rule refuses already; they are named here too, so that a
later change of the extension list or of the dot rule lets none of them through. And a deploy takes a .js file at any
depth below a top folder named api, functions or netlify, in any case, as its server code (DEPLOY_TOPS): such a path
is refused, while api/data.json and assets/api/x.js are not.

The limit of the rule: a tool that reads another name, or that loads what a page file names in its content (a CSS
file's @plugin or @config line for Tailwind, for example), run by a session's own choice in a page folder, can still
run a file that another session put there."""
import re

PATH_MAX = 200                      # characters of a path below pages/<name>/
DEPTH = 6                           # its parts, the file's name included
PART = re.compile(r"[A-Za-z0-9_-](?:[A-Za-z0-9._-]{0,118}[A-Za-z0-9_-])?")
EXTENSIONS = frozenset(("html", "css", "js", "json", "csv", "txt", "png", "jpg", "webp", "woff2", "svg"))
REFUSED_NAMES = {
    # what a tool that runs code takes code or commands from by default (a name in .jsonc, .cjs, .mjs or .ts fails
    # EXTENSIONS; karma.conf.js, protractor.conf.js and the like end in REFUSED_ENDINGS)
    "tools": ("node_modules", "package.json", "package-lock.json", "composer.json", "deno.json", "tsconfig.json",
              "jsconfig.json", "gulpfile.js", "gulpfile.babel.js", "gulpfile.esm.js", "gruntfile.js", "jakefile.js",
              "webpackfile.js", "gatsby-config.js", "gatsby-node.js", "nodemon.json", "nx.json", "bs-config.js",
              "bs-config.json", "firebase.json", "vercel.json", "now.json", "wrangler.json"),
    # an AI runtime's instructions and settings, as a file and as the folder that holds them: each first part of
    # door_targets.NEVER_PATHS but the door's own two, and Crush's
    "instructions": ("agents.md", "agents.override.md", "agent.md", "claude.md", "claude.local.md", "gemini.md",
                     ".claude", ".codex", ".agents", ".gemini", ".cursor", ".cursorrules", ".windsurf",
                     ".windsurfrules", ".clinerules", ".roo", ".roorules", ".continue", ".aider.conf.yml", ".opencode",
                     "opencode.json", "opencode.jsonc", ".kiro", ".junie", ".grok", ".grok-plugin", ".github",
                     ".husky", ".vscode", ".mcp.json", "crush.json"),
    # what a deploy in the folder takes as server code, at any depth (Cloudflare Pages' _worker.js, Vercel's middleware)
    "deploy": ("_worker.js", "middleware.js"),
}
# a build tool's or a test runner's config: vite, eslint, postcss, tailwind, prettier, webpack, rollup, babel, jest,
# astro, karma, protractor, wdio, nightwatch, tauri and the rest
REFUSED_ENDINGS = (".config.js", ".config.json", ".conf.js", ".conf.json")
REFUSED = frozenset(name for names in REFUSED_NAMES.values() for name in names)
DEVICES = frozenset(("con", "prn", "aux", "nul") + tuple(f"{port}{n}" for port in ("com", "lpt") for n in range(10)))
DEPLOY_TOPS = frozenset(("api", "functions", "netlify"))    # Vercel's, Cloudflare Pages' and Netlify's server code
DEPLOY_EXTENSION = "js"


def part_ok(part):
    """One part of a path, a folder's name or a file's: PART, no device name before its first ".", and none of the
    refused names or endings, in any case."""
    if not isinstance(part, str) or not PART.fullmatch(part):
        return False
    low = part.lower()
    return low not in REFUSED and not low.endswith(REFUSED_ENDINGS) and low.split(".", 1)[0] not in DEVICES


def path_ok(rel):
    """A file's path below pages/<name>/ ("assets/app.js"): at most PATH_MAX characters and DEPTH parts, each part_ok,
    a name that ends in one of EXTENSIONS, and no .js file below a top folder of DEPLOY_TOPS."""
    if not isinstance(rel, str) or not rel or len(rel) > PATH_MAX:
        return False
    parts = rel.split("/")
    if len(parts) > DEPTH or not all(part_ok(p) for p in parts) or "." not in parts[-1]:
        return False
    extension = parts[-1].rsplit(".", 1)[1]
    if extension not in EXTENSIONS:
        return False
    return not (len(parts) > 1 and parts[0].lower() in DEPLOY_TOPS and extension == DEPLOY_EXTENSION)
