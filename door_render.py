#!/usr/bin/env python3
"""The door's render helper: what a GitOps commit makes a cluster apply. Standard library only.

    python3 door_render.py box      one request on standard input, one JSON answer on standard output. systemd starts
                                    it for each connection to the door's render socket (door.py, ensure_render), in a
                                    box with no network and no key of the door.

A GitOps repository holds charts and Kustomize folders, and a cluster applies what they render, not their files. So a
line reader of a file cannot say what a commit does: a value and the template that uses it are two files, a template
builds a key from parts, and a patch changes an object of another file. The helper renders each chart and each
Kustomize folder that a commit touches, at HEAD and after the commit, with the two programs that ArgoCD runs, and
gives back the objects that differ. door_targets decides on them, outside the box.

It reads YAML with Helm's own parser (a chart of its own, READER, with fromYaml and toJson), which is the parser of
kubectl and ArgoCD. So no spelling of a manifest reads one way here and another way in the cluster.

The programs are pinned (PINS). The door's update puts them in TOOLS_DIR as root's files. The helper renders nothing
outside the box (boxed), and a caller that gets no render keeps the rules that need none.
"""
import base64
import collections
import copy
import hashlib
import io
import json
import os
import posixpath
import re
import resource
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # python3 -I leaves the code's own folder out

TOOLS_DIR = "/opt/fleet-door/tools"
# The versions of ArgoCD's stable branch on 12 November 2026 (hack/tool-versions.sh), each more than 7 days old. The
# SHA-256 of each archive is the publisher's own, and the program's is of the one member that the door takes.
PINS = {
    "helm": {
        "version": "v4.3.1", "url": "https://get.helm.sh/helm-v4.3.1-linux-{arch}.tar.gz",
        "member": "linux-{arch}/helm",
        "amd64": {"archive": "0403a88ae20913d11b10a2467b50087721fea7581736da6b9d3992f5357fe54b",
                  "program": "b66cb19f2b31f9d427632ea6c4b4a1ff89b74ecaeaee323cd166da41a7af53bd"},
        "arm64": {"archive": "8cf8f66ecbc252ac8f7f06cca68aba88508ddfde3a6a34feb1678ad1694b4f88",
                  "program": "d459cbff1331af4326a6f97ea83c547742b4056dac7404f20fc436c084178c43"}},
    "kustomize": {
        "version": "v5.8.3", "url": "https://github.com/kubernetes-sigs/kustomize/releases/download/"
                                    "kustomize%2Fv5.8.3/kustomize_v5.8.3_linux_{arch}.tar.gz",
        "member": "kustomize",
        "amd64": {"archive": "cb9e31198d3f63b44848bd0afc4c8efc56e6cfef9c93a4a39a211940e6decd61",
                  "program": "a5e53d28755098b003ae2b6bff7b1650a411a366a0c800c1ea1b677e0cfff747"},
        "arm64": {"archive": "9867b76482cfc6d25b546abc1d2b5a32bd137505aba640649b4b378f64f6d68f",
                  "program": "dd14c7e37e65cd2ec6dd07dfaf0bf02355113d9b925dfa47c1354134a6f8051b"}},
}
# A repository's own generator of a file that the door adds to a commit (DECLARATION, generated): a program that is a
# whole folder, not one file. Homebrew's portable Ruby runs from where it lies; its release of 17 September 2025. The
# SHA-256 of each archive is GitHub's digest of the release's asset, and the program's is of bin/ruby in it. The door's
# update unpacks the folder (door.ensure_tree), and the render's own two programs do not wait for it.
TREE_PINS = {
    "ruby": {
        "version": "3.4.6", "tree": "portable-ruby/3.4.6/", "member": "portable-ruby/3.4.6/bin/ruby",
        "url": "https://github.com/Homebrew/homebrew-portable-ruby/releases/download/3.4.6/"
               "portable-ruby-3.4.6.{brew}_linux.bottle.tar.gz",
        "brew": {"amd64": "x86_64", "arm64": "arm64"},
        "amd64": {"archive": "40932a3950ccc8bf9d13d98e692e5518427cc66b4f9520956cec349629d25259",
                  "program": "b1a45dd9bc274a34d7b35642f7785365857e60b90cdd4c3fbac16d85239aec20"},
        "arm64": {"archive": "8e99050efd36456f4740f1c5f048b75290dd646554b0c1b153eb831a9ae1e3e8",
                  "program": "cc8afeed9680585b0846a4c59dd935330b2b27623724d34fc224e0c4ab347903"}},
}
# The flags that a pinned program of TREE_PINS starts with in the box: Ruby with no RubyGems (the coordinator of the
# DevOps plan, 16 November 2026), whose classes are the known chains from a YAML tag to a program's own commands. The
# standard library still loads: a generator's json, yaml, digest and set are in it.
TREE_FLAGS = {"ruby": ["--disable-gems"]}
# What the box must not reach: the door's two folders and its Teleport bot's token (door.py ETC, STATE, AWS_TOKEN_FILE)
KEY_PATHS = ("/etc/fleet-door", "/var/lib/fleet-door", "/opt/machine-id")
RUN_SECONDS = 30                    # one run of a program
RUN_BYTES = 32 * 1024 * 1024        # and the most that it writes
TOTAL_SECONDS = 110                 # one request
TAR_MAX = 64 * 1024 * 1024          # the repository's tarball
TREE_FILES = 100000
TREE_BYTES = 1024 * 1024 * 1024
HEAD_MAX = 8 * 1024 * 1024          # one file at HEAD that the answer carries
READ_MAX = 1024 * 1024              # one file that the helper reads as it is: an Application, a kustomization
ANSWER_MAX = 24 * 1024 * 1024
UNITS_MOST = 16                     # charts and Kustomize folders that one commit touches
SETS_MOST = 12                      # value sets of one chart
KUSTOMIZATIONS = ("kustomization.yaml", "kustomization.yml", "Kustomization")
READER = {
    "Chart.yaml": "apiVersion: v2\nname: reader\nversion: 0.0.0\n",
    # each file of in/ is one YAML document: its name, and the object that the parser reads in it
    "templates/out.yaml": '{{- $out := dict }}{{- range $path, $_ := .Files.Glob "in/*" }}'
                          '{{- $_ := set $out (base $path) ($.Files.Get $path | fromYaml) }}{{- end }}'
                          '{{ dict "docs" $out | toJson }}\n',
}
# What a program's error may say to the agent: only these words of it, and a file with its line. A program quotes the
# text that it could not read, and that text can be a file that the agent may not read (a secret path).
HINTS = ("nil pointer evaluating", "map has no entry for key", "wrong type for value", "not defined",
         "missing in charts/ directory", "must specify --enable-helm", "no such file or directory",
         "is not in or below", "accumulating resources", "YAML parse error", "error converting YAML to JSON",
         "values don't meet the specifications of the schema", "Chart.yaml file is missing", "parse error",
         "missing value for", "unexpected", "unclosed action", "unable to find", "no matches for",
         "already registered id", "cycle detected", "dial tcp", "no such host", "unsupported protocol scheme")
# The file that helm itself names at the start of its error, before any text of a template
HINT_FILE = re.compile(r"Error: (?:template: |execution error at \(|parse error at \(|YAML parse error on )"
                       r"([\w./@+-]{1,200}\.(?:ya?ml|tpl|txt|json))")
SOURCE = re.compile(r"# Source: ([\w./@+-]{1,200})\n")
MARK = re.compile(r"---[ \t]*\r?")
def hidden_path(path, exposure):
    """True for a path that the door gives no agent: door_targets.gitops_path_refused, with the access file's
    exposure register, which the door sends with a request."""
    import door_targets
    return door_targets.gitops_path_refused(path, {"exposure": list(exposure)}) is not None


class Failed(Exception):
    "One render or one reading that could not be made: its words go to the report."


class Late(Exception):
    "The whole request is over its time."


class Skip(Exception):
    "No render can be made here at all: the caller keeps the rules that need none."


def tool_path(name):
    return f"{TOOLS_DIR}/{name}-{PINS[name]['version']}/{name}"


def tree_tool_path(name):
    "The program of a pinned folder (TREE_PINS), where the door's update unpacks it."
    pin = TREE_PINS[name]
    return f"{TOOLS_DIR}/{name}-{pin['version']}/{pin['member']}"


def installed_tools():
    "The pinned programs as the door's update placed them, or None when one is not there."
    tools = {name: [tool_path(name)] for name in PINS}
    return tools if all(os.access(argv[0], os.X_OK) for argv in tools.values()) else None


# ---------------------------------------------------------------- the box

def probe():
    """What this process can reach: the families of socket that it can make, the network interfaces that are up
    beside the loopback, the key paths that it can read, and its user. boxed is true when it can reach none of them
    and is not root. A kernel gives each new network namespace its tunnel devices (sit0, tunl0), which are down."""
    families = []
    for name in ("AF_INET", "AF_INET6", "AF_UNIX", "AF_NETLINK", "AF_PACKET"):
        family = getattr(socket, name, None)
        if family is None:
            continue
        try:
            socket.socket(family, socket.SOCK_DGRAM if name != "AF_PACKET" else socket.SOCK_RAW).close()
            families.append(name)
        except OSError:
            pass
    interfaces = []
    try:
        for name in sorted(os.listdir("/sys/class/net")):
            try:
                with open(f"/sys/class/net/{name}/flags") as f:
                    if name != "lo" and int(f.read().strip(), 16) & 1:      # IFF_UP
                        interfaces.append(name)
            except (OSError, ValueError):
                pass
    except OSError:
        interfaces = None           # no /sys here (a Mac): the sockets say it
    keys = []
    for path in KEY_PATHS:
        try:
            os.listdir(path)
            keys.append(path)
        except NotADirectoryError:
            keys.append(path)
        except OSError:
            pass
    facts = {"sockets": families, "interfaces": interfaces, "keys": keys, "user": os.geteuid(),
             "tools": {name: os.access(tool_path(name), os.X_OK) for name in PINS}}
    facts["boxed"] = not families and not interfaces and not keys and os.geteuid() != 0
    return facts


# ---------------------------------------------------------------- programs

class Runner:
    """The programs, a scratch folder and the request's time. Each run has an empty environment, no input, a time and
    a cap on what it writes."""

    def __init__(self, tools, scratch, seconds=TOTAL_SECONDS, log=False):
        self.tools, self.scratch, self.until, self.n = tools, scratch, time.monotonic() + seconds, 0
        self.log = log              # in the box: a program's own error goes to the unit's journal, which root reads
        self.quiet = False          # for a unit that can read what no agent may read: no word of a program's error
        self.read = {}              # a YAML document's text -> the object that the parser read in it, or None
        self.home = os.path.join(scratch, "home")
        os.makedirs(self.home, exist_ok=True)

    def on_time(self):
        "Late when the request is over its time: the work between two runs of a program counts too."
        if self.until - time.monotonic() <= 1:
            raise Late()

    def folder(self, prefix):
        self.n += 1
        path = os.path.join(self.scratch, f"{prefix}-{self.n}")
        os.makedirs(path)
        return path

    def run(self, tool, args, cwd):
        """The standard output of one run, or Failed with the words of its error that an agent may read."""
        self.on_time()
        left = self.until - time.monotonic()
        argv = self.tools[tool] + args
        work = self.folder("run")
        env = {"PATH": "/usr/bin:/bin", "HOME": self.home, "LANG": "C.UTF-8", "HELM_NO_PLUGINS": "1",
               "HELM_PLUGINS": os.path.join(self.home, "no-plugins"), "TMPDIR": work}
        try:
            with open(os.path.join(work, "out"), "wb") as out, open(os.path.join(work, "err"), "wb") as err:
                done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err, cwd=cwd, env=env,
                                      timeout=min(RUN_SECONDS, left),
                                      preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_FSIZE,
                                                                            (RUN_BYTES, RUN_BYTES)))
            with open(os.path.join(work, "out"), "rb") as f:
                said = f.read(RUN_BYTES + 1)
            with open(os.path.join(work, "err"), "rb") as f:
                error = f.read(65536).decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            if self.until - time.monotonic() <= 1:
                raise Late() from None
            raise Failed(f"{tool} took longer than {RUN_SECONDS} seconds") from None
        except OSError as e:
            raise Failed(f"{tool} did not start ({e.__class__.__name__})") from None
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if done.returncode != 0 or len(said) >= RUN_BYTES:
            if self.log:
                print(f"{' '.join(argv)[:300]}: {done.returncode}: {error[-2000:]}", file=sys.stderr)
            if done.returncode < 0 or len(said) >= RUN_BYTES:
                raise Failed(f"{tool} wrote more than {RUN_BYTES // 2 ** 20} MiB, or was stopped")
            raise Failed(f"{tool} failed{'' if self.quiet else hint(error)}")
        try:
            return said.decode("utf-8")
        except UnicodeDecodeError:
            raise Failed(f"{tool} wrote bytes that are not UTF-8") from None


def hint(error):
    """The words of a program's error that an agent may read. Where helm names a template at the start of its error,
    only that file: a template chooses the line where it fails, the kind of its error and the text of it (`fail`),
    and can choose them by what it read. For every other error, the first phrase of HINTS that it holds. Never the
    error itself."""
    found = HINT_FILE.match(error.lstrip())
    if found:
        return f": in {found.group(1)}"
    said = [h for h in HINTS if h in error][:1]
    return ": " + said[0] if said else ""


# ---------------------------------------------------------------- the two trees

def safe(path):
    "A path of the repository as its parts, or None: relative, with no empty part, dot or dot-dot."
    parts = path.split("/") if isinstance(path, str) else []
    return parts if parts and not any(p in ("", ".", "..") or "\0" in p or "\\" in p for p in parts) else None


def unpack(raw, into, ends=None):
    """The repository's tarball, as GitHub packs it (one top folder), into a folder: files, folders, and the links
    that stay in the tree. Returns [(the path of a link, the path that it names)] for the links that it kept. ends, a
    list, gets the path where each link really ends, also of a link to a folder above itself, which is not kept."""
    count = size = 0
    links = []
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tar:
            for member in tar:
                parts = safe(member.name.split("/", 1)[1]) if "/" in member.name else None
                if parts is None:
                    continue
                dest = os.path.join(into, *parts)
                count, size = count + 1, size + (member.size if member.isreg() else 0)
                if count > TREE_FILES or size > TREE_BYTES:
                    raise Skip(f"the repository has more than {TREE_FILES} files or {TREE_BYTES // 2 ** 30} GiB")
                if member.isdir():
                    os.makedirs(dest, exist_ok=True)
                elif member.isreg():
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with open(dest, "wb") as f:
                        shutil.copyfileobj(tar.extractfile(member), f)
                    os.chmod(dest, 0o755 if member.mode & 0o100 else 0o644)
                elif member.issym():
                    links.append((parts, member.linkname))
    except (tarfile.TarError, OSError, EOFError) as e:
        raise Skip(f"the repository's tarball cannot be read ({e.__class__.__name__})") from None
    root, kept = os.path.realpath(into), []
    try:
        for parts, target in links:     # after every file, so that no file is written through a link
            names = posixpath.normpath(posixpath.join("/".join(parts[:-1]), target))
            dest = os.path.join(into, *parts)
            if target.startswith("/") or names == ".." or names.startswith("../") or os.path.lexists(dest):
                continue                # a link that leaves the repository: ArgoCD refuses such a repository whole
            at = into
            for part in parts[:-1]:     # its folders, one by one: none of them is a link, and none is made under one
                at = os.path.join(at, part)
                if os.path.islink(at) or (os.path.lexists(at) and not os.path.isdir(at)):
                    break
                if not os.path.lexists(at):
                    os.mkdir(at)
            else:
                os.symlink(target, dest)
                kept.append(("/".join(parts), "" if names == "." else names))
        for link, _names in kept if ends is not None else ():
            ends.append(os.path.relpath(os.path.realpath(os.path.join(into, *link.split("/"))), root))
        # A link can name a path through another link, so the text of its target does not say where it ends. Each
        # link that ends outside the tree, or at a folder above itself, goes; and again, until none is left.
        while True:
            bad = {link for link, _names in kept if stray(root, os.path.join(into, *link.split("/")))}
            if not bad:
                break
            for link in bad:
                os.unlink(os.path.join(into, *link.split("/")))
            kept = [(link, names) for link, names in kept if link not in bad]
    except (OSError, RecursionError) as e:       # a chain of a thousand links ends Python's own reading of a path
        raise Skip(f"the repository's links cannot be made ({e.__class__.__name__})") from None
    return kept


def stray(root, link):
    "True for a link that ends outside the tree whose real path is `root`, or at a folder above itself."
    real, above = os.path.realpath(link), os.path.realpath(os.path.dirname(link))
    return not real.startswith(root + os.sep) or above == real or above.startswith(real + os.sep)


def stray_links(tree):
    "The paths of the links of a tree that end outside it or above themselves."
    root, found = os.path.realpath(tree), []
    for folder, dirs, names in os.walk(tree):
        for name in dirs + names:
            full = os.path.join(folder, name)
            if os.path.islink(full) and stray(root, full):
                found.append(os.path.relpath(full, tree).replace(os.sep, "/"))
    return found


def also_at(links, path):
    """The other paths at which a tree shows one file: under each link that names the file or a folder above it. A
    chart reads a file of another folder through such a link, so a change of the file is a change of the chart."""
    found, left = [], [(path, 0)]
    while left:
        at, depth = left.pop()
        for link, names in links:
            if depth < 4 and (at == names or names == "" or at.startswith(names + "/")):
                other = link + at[len(names):] if names else link + "/" + at
                if other != path and other not in found:
                    found.append(other)
                    left.append((other, depth + 1))
    return found


def copy_tree(src, dst):
    "A second tree of hard links, so that a tree of 1,000 files costs no second copy of them."
    for folder, _dirs, names in os.walk(src):
        rel = os.path.relpath(folder, src)
        os.makedirs(os.path.join(dst, rel), exist_ok=True)
        for name in names + [d for d in _dirs if os.path.islink(os.path.join(folder, d))]:
            a, b = os.path.join(folder, name), os.path.join(dst, rel, name)
            if os.path.islink(a):
                os.symlink(os.readlink(a), b)
            else:
                os.link(a, b)


def put(tree, path, data, mode):
    "One file of the commit on the second tree: written new, never through a link and never into the first tree's file."
    parts = safe(path)
    if parts is None:
        raise Failed(f"{path} is no path of a repository")
    at = tree
    for part in parts[:-1]:
        at = os.path.join(at, part)
        if os.path.islink(at) or (os.path.lexists(at) and not os.path.isdir(at)):
            raise Failed(f"{path} goes through a link or a file")
    dest = os.path.join(tree, *parts)
    if os.path.isdir(dest) and not os.path.islink(dest):
        raise Failed(f"{path} is a folder at HEAD")
    if os.path.lexists(dest):
        os.unlink(dest)
    if data is None:
        return
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as f:
        f.write(data)
    os.chmod(dest, 0o755 if mode == "100755" else 0o644)


def read(tree, path, most=READ_MAX):
    "The bytes of one file of a tree, or None: no file, a link that leaves the tree, or more than `most` bytes."
    if path != "" and safe(path) is None:
        return None
    full = os.path.join(tree, *path.split("/")) if path else tree
    real, root = os.path.realpath(full), os.path.realpath(tree)
    if not (real == root or real.startswith(root + os.sep)) or not os.path.isfile(real) or \
            os.path.getsize(real) > most:
        return None
    with open(real, "rb") as f:
        return f.read()


def is_dir(tree, path):
    full = os.path.realpath(os.path.join(tree, *path.split("/")) if path else tree)
    root = os.path.realpath(tree)
    return (full == root or full.startswith(root + os.sep)) and os.path.isdir(full)


def is_file(tree, path):
    if path == "" or safe(path) is None:
        return False
    full, root = os.path.realpath(os.path.join(tree, *path.split("/"))), os.path.realpath(tree)
    return full.startswith(root + os.sep) and os.path.isfile(full)


def inside(base, name):
    "A path that a file of the folder `base` names, as a path of the repository, or None when it leaves it."
    if not isinstance(name, str) or "\0" in name or "://" in name or len(name) > 1000 or "\n" in name:
        return None
    path = posixpath.normpath(posixpath.join(base, name) if not name.startswith("/") else name.lstrip("/"))
    return None if path == ".." or path.startswith("../") else "" if path == "." else path


# ---------------------------------------------------------------- reading YAML

def split_docs(text):
    """The documents of a YAML stream, as every reader of a cluster splits them. A line that starts with a document
    mark and holds more than the mark, and a line that ends a document (...), are Failed: one reader of a cluster
    takes the rest of such a line and another drops it, so the door reads no stream that has one."""
    docs, lines = [], []
    for line in text.split("\n"):
        if line.startswith("---"):
            if not MARK.fullmatch(line):
                raise Failed("content on the line of a document mark")
            docs.append(lines)
            lines = []
        elif line.startswith("..."):
            raise Failed("a line that ends a document (...)")
        else:
            lines.append(line)
    docs.append(lines)
    return ["\n".join(doc).rstrip("\r\n") + "\n" for doc in docs
            if any(x.strip() and not x.lstrip().startswith("#") for x in doc)]


def read_yaml(runner, texts):
    """Each text, one YAML document, as the object that Helm's parser reads in it, or None: a document that it cannot
    read, or that is no object. One run of helm reads all the texts that no run read before."""
    new = [text for text in dict.fromkeys(texts) if text not in runner.read]
    if new:
        runner.read.update(zip(new, parse(runner, new)))
    return [runner.read[text] for text in texts]


def parse(runner, texts):
    chart = runner.folder("reader")
    for name, text in READER.items():
        os.makedirs(os.path.dirname(os.path.join(chart, name)), exist_ok=True)
        with open(os.path.join(chart, name), "w", encoding="utf-8") as f:
            f.write(text)
    os.makedirs(os.path.join(chart, "in"))
    for n, text in enumerate(texts):
        with open(os.path.join(chart, "in", f"{n:07d}"), "w", encoding="utf-8", newline="") as f:
            f.write(text)
    try:
        said = runner.run("helm", ["template", "reader", chart], chart)
    finally:
        shutil.rmtree(chart, ignore_errors=True)
    line = next((x for x in said.split("\n") if x.startswith('{"docs":')), None)
    try:
        docs = json.loads(line)["docs"]
    except (TypeError, ValueError, KeyError, RecursionError):
        raise Failed("the reader of YAML gave no answer") from None
    out = []
    for n in range(len(texts)):
        doc = docs.get(f"{n:07d}") if isinstance(docs, dict) else None
        # fromYaml gives exactly {"Error": "<text>"} for a text that it cannot read. A document with other keys
        # beside it is an object, and is read as one.
        unread = not isinstance(doc, dict) or (set(doc) == {"Error"} and isinstance(doc["Error"], str))
        out.append(None if unread else doc)
    return out


def file_docs(data):
    "The texts of the documents of one YAML file, or None: no file, too big, no UTF-8, or a stream that no reader splits."
    if data is None or len(data) > READ_MAX:
        return None
    try:
        return split_docs(data.decode("utf-8"))
    except (UnicodeDecodeError, Failed):
        return None


def read_file(runner, data):
    """The documents of one YAML file, each as its object or None (a template, or no object), or None for a file whose
    stream no reader splits."""
    texts = file_docs(data)
    return None if texts is None else read_yaml(runner, texts)


def objects(doc, depth=0):
    """The objects of one document as Kubernetes reads it: any document whose items is a list is a list, whatever its
    kind, and an item with no kind or apiVersion takes the list's (door_targets.listed_objects)."""
    import door_targets
    return door_targets.listed_objects(doc, depth)


def word(value):
    "A name out of a manifest as a refusal may print it: its letters, digits and a few marks, and 80 of them at most."
    return re.sub(r"[^\w.:/-]", "?", value)[:80] if isinstance(value, str) else ""


def label(doc):
    "One object's kind, namespace and name: the key of its group in a report, and never a word of one."
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = "/".join(x for x in (word(meta.get("namespace")), word(meta.get("name"))) if x)
    return (word(doc.get("kind")) or "an object with no kind") + (f" {name}" if name else "")


def strings(value, depth=0):
    "Every text in a value, at any depth: what a kustomization may name as a path."
    if isinstance(value, str):
        yield value
    elif depth < 40 and isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from strings(item, depth + 1)


def braces(value):
    return any("{{" in text for text in strings(value))


# ---------------------------------------------------------------- units

def chart_roots(trees, path):
    "The folders above a path that hold Chart.yaml, in either tree."
    parts, found = path.split("/")[:-1], []
    for n in range(len(parts), -1, -1):
        root = "/".join(parts[:n])
        if any(is_file(tree, posixpath.join(root, "Chart.yaml")) for tree in trees):
            found.append(root)
    return found


def kustomizations(tree):
    "{folder: the path of its kustomization file} for every folder of a tree that has one."
    found = {}
    for folder, dirs, names in os.walk(tree):
        dirs[:] = [d for d in dirs if d != ".git" and not os.path.islink(os.path.join(folder, d))]
        rel = os.path.relpath(folder, tree).replace(os.sep, "/")
        rel = "" if rel == "." else rel
        name = next((n for n in KUSTOMIZATIONS if n in names), None)
        if name:
            found[rel] = posixpath.join(rel, name)
    return found


# What a key of a kustomization can take by its name: each text of its list, and each text of these fields of an entry.
# A key in no list here counts with every text that it holds. Kustomize reads a key in any case of its letters, as
# Go's JSON does (casefold: it takes two letters outside ASCII for k and s too).
KUSTOMIZE_TAKES = {
    **dict.fromkeys(("resources", "bases", "components", "crds", "configurations", "patchesstrategicmerge"), ()),
    **dict.fromkeys(("patches", "patchesjson6902", "replacements", "openapi"), ("path",)),
    **dict.fromkeys(("configmapgenerator", "secretgenerator"), ("files", "envs", "env"))}
KUSTOMIZE_TAKES_NONE = {"apiversion", "kind", "metadata", "nameprefix", "namesuffix", "namespace", "commonlabels",
                        "labels", "commonannotations", "images", "imagetags", "replicas", "vars", "sortoptions",
                        "generatoroptions", "buildmetadata"}
CHART_KEYS = {"helmcharts", "helmchartinflationgenerator"}
# A chart comes from elsewhere by all that its entry says but these, and but the name of its release. That one stands
# before the chart in helm's arguments, so it counts where helm takes it for a flag.
CHART_FILES = {"valuesfile", "additionalvaluesfiles", "values"}
CHART_TAKES_NONE = {"valuesinline", "valueslocal", "valuesmerge", "releasenamespace", "namespace", "nametemplate",
                    "includecrds", "skiphooks", "skiptests", "apiversions", "kubeversion", "debug"}
# A plugin: its config, the path of its config, or a folder of them. Kustomize's own ones name what they read in these
# fields, and one of them takes a chart. Any other one can be a program, and so can one with a function's annotation.
PLUGIN_KEYS = {"generators", "transformers", "validators"}
PLUGIN_FILES = {"path", "paths", "files", "envs", "env"}
PLUGINS = {"ConfigMapGenerator", "SecretGenerator", "PatchTransformer", "PatchJson6902Transformer",
           "PatchStrategicMergeTransformer", "ReplacementTransformer", "AnnotationsTransformer", "HashTransformer",
           "ImageTagTransformer", "LabelTransformer", "LegacyOrderTransformer", "NamespaceTransformer",
           "PrefixTransformer", "PrefixSuffixTransformer", "ReplicaCountTransformer", "SortOrderTransformer",
           "SuffixTransformer", "ValueAddTransformer"}
FUNCTION = re.compile(r"(?i)config\.(?:kubernetes|k8s)\.io|configFn")
# What Kustomize takes for an address before it looks for a folder of that name (its NewRepoSpecFromURL; gh: in older
# ones)
REMOTE = re.compile(r"(?i)(?:git::)?(?:(?:ssh|https?|file)://|[a-z][a-z0-9-]*@|github\.com[/:]|gh:)")
# A key at the start of a line, where no parser reads the text
LINE_KEY = re.compile(r"[\"']?(\w+)[\"']?\s*:(?!\S)")


class Kustomize:
    """The Kustomize folders of one tree, and what each one can read. A kustomization names files and folders in many
    keys, and a key that the helper does not know must not hide one. So every text of a kustomization is taken as a
    path: a folder that it names is read whole, and the kustomization of that folder in turn."""

    def __init__(self, runner, tree):
        self.tree, self.files = tree, kustomizations(tree)
        folders = sorted(self.files)
        data = [read(tree, self.files[f]) for f in folders]
        self.texts = [(one or b"").decode("utf-8", "replace") for one in data]
        self.unread = {f for f, one in zip(folders, data) if one is None}       # unread_kustomization
        self.runner, self.folders, self.read, self.reached = runner, folders, None, {}
        self.named, self.taken = set(), None

    @property
    def docs(self):
        if self.read is None:
            self.read = dict(zip(self.folders, read_yaml(self.runner, self.texts)))
        return self.read

    def real(self, path):
        "The path in the tree of the file or the folder that a path names, with each link followed."
        root = os.path.realpath(self.tree)
        at = os.path.relpath(os.path.realpath(os.path.join(root, *path.split("/"))), root).replace(os.sep, "/")
        return "" if at == "." else at

    def name(self, apps):
        "Keeps in `named` the folders that a source of one of these Applications names, also through a link."
        for app, _file in apps:
            for _name, _namespace, source, _every, _patched in sources(app):
                path = source.get("path")
                if isinstance(path, str) and "chart" not in source and inside("", path) is not None:
                    self.named |= {inside("", path), self.real(inside("", path))}

    def component(self, folder):
        doc = self.docs.get(folder)
        return isinstance(doc, dict) and doc.get("kind") == "Component"

    def takes(self, folder):
        "The folders that the kustomization of this folder names as its components."
        doc, found = self.docs.get(folder), set()
        for key, value in doc.items() if isinstance(doc, dict) else ():
            for name in value if key.casefold() == "components" and isinstance(value, list) else ():
                path = inside(folder, name)
                if path is not None and not REMOTE.match(name):
                    found.add(self.real(path))
        return found

    @property
    def used(self):
        """The folders that a folder which is built by itself takes as a component, directly or through another one. No
        such folder takes Components that only take each other, so nothing but its own build shows one of those."""
        if self.taken is None:
            takes = {folder: self.takes(folder) for folder in self.folders}
            under, seen, self.taken = set().union(*takes.values()), set(), set()
            left = [f for f in self.folders if not self.component(f) or f in self.named or f not in under]
            while left:
                at = left.pop()
                if at not in seen:
                    seen.add(at)
                    self.taken |= takes.get(at, set())
                    left += takes.get(at, ())
        return self.taken

    def shared(self, folder):
        "True for a Component that a folder which is built by itself takes, and that no Application names by its path."
        return self.component(folder) and folder not in self.named and folder in self.used

    def reach(self, folder, ends=True):
        """(folders, files) that a build of this folder can read. Kustomize follows a link and reads on from where it
        ends; without ends, the paths as the kustomizations write them alone."""
        if (folder, ends) in self.reached:
            return self.reached[folder, ends]
        self.runner.on_time()
        folders, files, left = set(), set(), [folder]
        while left:
            at = left.pop()
            if at in folders:
                continue
            folders.add(at)
            for text in strings(self.docs.get(at)):
                for name in [text] + ([text.partition("=")[2]] if "=" in text else []):    # a generator's key=path
                    path = inside(at, name)
                    if path is None:
                        continue
                    if is_dir(self.tree, path):
                        left += [path, self.real(path)] if ends else [path]
                    elif is_file(self.tree, path):
                        files.add(path)
        self.reached[folder, ends] = (folders, files)
        return folders, files

    def outside(self, folder, there=False):
        """The names by which a build of this folder can take something that is not in the tree: an address, a file
        that is not there, and in one text each all that a chart or a plugin's config says of where it comes from.
        there: also each name of a file or a folder that is there, so that one which a commit deletes is no new name."""
        found, seen, left, configs = set(), set(), [self.real(folder)], []

        def text_of(path):
            "The whole text of a file, however big: Kustomize reads it too."
            return (read(self.tree, path, most=TAR_MAX) or b"").decode("utf-8", "replace")

        def take(at, name, whole=None, folders=left):
            "The path of a file that is there. A folder that is there is read on, and any other name counts."
            path = None if name.startswith("/") or REMOTE.match(name) else inside(at, name)
            if there:
                found.add(whole or name)
            if path is not None and is_file(self.tree, path):
                return path
            if path is not None and is_dir(self.tree, path):
                folders.append(self.real(path))
            else:
                found.add(whole or name)
            return None

        def given(text):
            "The objects of a text that is no name but the thing itself, or None. A name of one line needs no parser."
            if REMOTE.match(text) or not ("\n" in text or text.startswith("{")):
                return None
            docs = parsed(text)
            return docs if docs and all(isinstance(doc, dict) for doc in docs) else None

        def parsed(text):
            try:
                return read_yaml(self.runner, split_docs(text))
            except Failed:
                return [None]

        def fields(at, entry, keys):
            for key, names in entry.items():
                key = key.casefold()
                for name in strings(names) if key in keys else ():
                    if key != "paths" or given(name) is None:       # a patch by its path, or the patch itself
                        take(at, name.partition("=")[2] if key == "files" and "=" in name else name, name)

        def chart(at, entry, shared=None):
            fields(at, entry, CHART_FILES)
            said = sorted(json.dumps([key.casefold(), value], sort_keys=True) for key, value in entry.items()
                          if key.casefold() not in CHART_TAKES_NONE | CHART_FILES and not (
                              key.casefold() == "releasename" and isinstance(value, str) and value[:1] != "-"))
            if said:
                found.add(json.dumps([said, shared], sort_keys=True))

        def plugin(at, name):
            docs, text = given(name), name
            if docs is None:
                path = take(at, name, folders=configs)
                if path is None:
                    return
                text = text_of(path)
                docs = parsed(text)
            for doc in docs:
                meta = doc.get("metadata") if isinstance(doc, dict) else None
                if not isinstance(meta, dict) or not all(isinstance(word, str) for word in (
                        doc.get("apiVersion"), doc.get("kind"), meta.get("name"))):
                    found.add(text)         # no object for Kustomize, which takes the text for a name then
                elif doc["apiVersion"] != "builtin" or FUNCTION.search(json.dumps(doc)) or \
                        doc["kind"] not in PLUGINS | {"HelmChartInflationGenerator"}:
                    found.add(json.dumps(doc, sort_keys=True))
                elif doc["kind"] not in PLUGINS:
                    chart(at, doc)
                else:
                    fields(at, doc, PLUGIN_FILES)
                    for key, value in doc.items():
                        for entry in value if key.casefold() == "replacements" and isinstance(value, list) else ():
                            if isinstance(entry, dict):
                                fields(at, entry, {"path"})

        def words(at, text):
            """A kustomization that no parser reads: each word of its lines that can be such a name, but of a comment
            and of a key that takes none."""
            key = ""
            for line in text.splitlines():
                self.runner.on_time()
                top = LINE_KEY.match(line)
                key = top.group(1).casefold() if top else key
                if key not in KUSTOMIZE_TAKES_NONE and not line.lstrip().startswith("#"):
                    for name in re.split(r"[\s\[\]{},\"']+", line):
                        if re.search(r"[/.:@]", name.rstrip(":")):
                            take(at, name)
        while left:
            at = left.pop()
            if at in seen or at not in self.files:
                continue
            self.runner.on_time()
            seen.add(at)
            doc = self.docs.get(at)
            if not isinstance(doc, dict) or read(self.tree, self.files[at]) is None:    # docs has {} for a big one
                words(at, text_of(self.files[at]))
                continue
            shared = [value for key, value in doc.items() if key.casefold() == "helmglobals"]
            for key, value in doc.items():
                key = key.casefold()
                if key in KUSTOMIZE_TAKES_NONE:
                    continue
                if key not in KUSTOMIZE_TAKES and key not in CHART_KEYS | PLUGIN_KEYS:
                    found.update(strings(value))
                    continue
                for entry in value if isinstance(value, list) else [value]:
                    if isinstance(entry, dict):
                        if key in CHART_KEYS:
                            chart(at, entry, shared)
                        else:
                            fields(at, entry, KUSTOMIZE_TAKES.get(key, ()))
                    elif isinstance(entry, str) and key in PLUGIN_KEYS:
                        plugin(at, entry)
                    elif isinstance(entry, str) and (key != "patchesstrategicmerge" or given(entry) is None):
                        take(at, entry)
        for at in configs:      # by all of its texts: a patch among them can write a name into a config
            folders, files = self.reach(at)
            found.update(map(text_of, files | {self.files[f] for f in folders if f in self.files}))
        return found

    def reads(self, folder, path, ends=True):
        folders, files = self.reach(folder, ends)
        return path in files or any(f == "" or path == f or path.startswith(f + "/") for f in folders)


# ---------------------------------------------------------------- Applications

APP_FILES = (".yaml", ".yml", ".json")
APP_KIND = re.compile(r"(?i)kind[\"']?\s*:\s*[\"']?application(?:set)?\b")
HELM_KEYS = {"valueFiles", "values", "valuesObject", "parameters", "fileParameters", "releaseName", "namespace",
             "kubeVersion", "apiVersions", "skipCrds", "skipTests", "skipSchemaValidation",
             "ignoreMissingValueFiles", "passCredentials", "version"}


def application_texts(tree, skipped=None):
    """([the text of each document of a tree that may hold an Application], [its file], the first file that may hold
    one and that no reader splits or None). skipped: a list that takes each such file instead, so that the reading
    goes on (source_report, which names them all)."""
    texts, where = [], []
    for folder, dirs, names in os.walk(tree):
        dirs[:] = [d for d in dirs if d != ".git" and not os.path.islink(os.path.join(folder, d))]
        for name in names:
            if not name.lower().endswith(APP_FILES):
                continue
            rel = os.path.relpath(os.path.join(folder, name), tree).replace(os.sep, "/")
            data = read(tree, rel, most=HEAD_MAX)
            if data is None or b"argoproj.io" not in data:
                continue
            try:
                docs = split_docs(data.decode("utf-8"))
            except (UnicodeDecodeError, Failed):
                if APP_KIND.search(data.decode("utf-8", "replace")):
                    if skipped is None:
                        return [], [], rel
                    skipped.append(rel)
                continue
            docs = [d for d in docs if "argoproj.io" in d]
            texts.extend(docs)
            where.extend([rel] * len(docs))
    return texts, where, None


def applications(runner, found_texts, skipped=None):
    """([(an Application or an ApplicationSet that a file of a tree holds, that file)], the first file with one that
    the parser cannot read or None). They say with which values a cluster renders a chart, so one that is not read
    leaves every unit unknown. skipped: as application_texts."""
    texts, where, bad = found_texts
    if bad:
        return [], bad
    found = []
    for doc, text, rel in zip(read_yaml(runner, texts), texts, where):
        if doc is None:
            if APP_KIND.search(text):
                if skipped is None:
                    return [], rel
                skipped.append(rel)
            continue
        found.extend((o, rel) for o in objects(doc) if o.get("kind") in ("Application", "ApplicationSet"))
    return found, None


def sources(app):
    """[(the Application's name, its namespace of destination, one source, all its sources, whether the Application
    is the template of an ApplicationSet whose words the door cannot follow)]."""
    spec, meta = app.get("spec"), app.get("metadata")
    patched = False
    if app.get("kind") == "ApplicationSet":
        patched = isinstance(spec, dict) and bool(spec.get("templatePatch"))
        template = spec.get("template") if isinstance(spec, dict) else None
        spec, meta = (template.get("spec"), template.get("metadata")) if isinstance(template, dict) else (None, None)
    if not isinstance(spec, dict):
        return []
    every = [s for s in [spec.get("source")] + (spec.get("sources") if isinstance(spec.get("sources"), list) else [])
             if isinstance(s, dict)]
    name = meta.get("name") if isinstance(meta, dict) else None
    dest = spec.get("destination") if isinstance(spec.get("destination"), dict) else {}
    return [(name, dest.get("namespace"), s, every, patched) for s in every]


def names_root(source, root):
    "True when a source of an Application names this folder of the repository, or a folder that only a cluster knows."
    path = source.get("path")
    if not isinstance(path, str) or "chart" in source:
        return False
    return "{{" in path or inside("", path) == root


class Unknown(Exception):
    "An Application gives a unit an input that the door cannot give it."


def value_set(name, namespace, source, every, patched, root):
    """What one source of an Application gives a chart: {release, namespace, steps, flags}, where steps are ("file",
    a path of the repository, may be missing), ("text", YAML), ("json", an object) and ("arg", flag, value), in
    ArgoCD's order. Unknown when the door cannot give the chart the same."""
    if "plugin" in source or patched:
        raise Unknown("a plugin or a patch of an ApplicationSet")
    helm = source.get("helm") if "helm" in source else {}
    if not isinstance(helm, dict):
        raise Unknown("helm settings that are no object")
    if braces(helm):
        raise Unknown("values that an ApplicationSet fills in")
    odd = sorted(set(helm) - HELM_KEYS)
    if odd:
        raise Unknown(f"the helm setting {word(odd[0])[:40]}")

    def text(value, fallback):
        return value if isinstance(value, str) and value and "{{" not in value else fallback

    def tree_path(value):
        if not isinstance(value, str):
            raise Unknown("a values file that is no text")
        if value.startswith("$"):           # $<ref>/<path>: a file of another source of the same Application
            ref, _, rest = value[1:].partition("/")
            other = next((s for s in every if s.get("ref") == ref), None)
            if other is None or "chart" in other or other.get("repoURL") != source.get("repoURL") or \
                    other.get("targetRevision") != source.get("targetRevision"):
                raise Unknown("a values file of another repository or revision")
            path = inside("", rest)
        else:
            path = inside(root, value)
        if path is None:
            raise Unknown("a values file at a URL or outside the repository")
        return path
    steps, flags = [], []
    files = helm.get("valueFiles") or []
    if not isinstance(files, list):
        raise Unknown("valueFiles that are no list")
    for value in files:
        steps.append(("file", tree_path(value), helm.get("ignoreMissingValueFiles") is True))
    if isinstance(helm.get("valuesObject"), dict):
        steps.append(("json", helm["valuesObject"]))
    elif isinstance(helm.get("values"), str) and helm["values"].strip():
        steps.append(("text", helm["values"]))
    elif helm.get("values") or helm.get("valuesObject"):
        raise Unknown("values that are no text and no object")
    for key, flag in (("parameters", "--set"), ("fileParameters", "--set-file")):
        entries = helm.get(key) or []
        if not isinstance(entries, list):
            raise Unknown(f"{key} that are no list")
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise Unknown(f"one of the {key} has no name")
            if key == "fileParameters":
                steps.append(("setfile", entry["name"], tree_path(entry.get("path"))))
                continue
            value = entry.get("value", "")
            value = json.dumps(value) if isinstance(value, bool) else str(value)
            # ArgoCD's own escape (cleanSetParameters): a list in braces stays as it is, and else a comma that has
            # no backslash before it gets one
            if not (value.startswith("{") and value.endswith("}")):
                value = re.sub(r"(?<!\\),", r"\\,", value)
            steps.append(("arg", "--set-string" if entry.get("forceString") is True else flag,
                          f"{entry['name']}={value}"))
    if isinstance(helm.get("kubeVersion"), str):
        flags += ["--kube-version", helm["kubeVersion"]]
    versions = helm.get("apiVersions") or []
    if not isinstance(versions, list) or not all(isinstance(v, str) for v in versions):
        raise Unknown("apiVersions that are no list of texts")
    for version in versions:
        flags += ["--api-versions", version]
    if helm.get("skipCrds") is not True:
        flags.append("--include-crds")
    if helm.get("skipTests") is True:
        flags.append("--skip-tests")
    if helm.get("skipSchemaValidation") is True:
        flags.append("--skip-schema-validation")
    return {"release": text(helm.get("releaseName"), None) or text(name, None),
            "namespace": text(helm.get("namespace"), None) or text(namespace, None), "steps": steps, "flags": flags,
            "name": f"the values of the Application {word(name) or 'with no name'}"}


def release_name(root):
    name = re.sub(r"[^a-z0-9-]+", "-", posixpath.basename(root).lower()).strip("-")[:40]
    return name or "release"


OWN = {"release": None, "namespace": None, "steps": [], "flags": ["--include-crds"], "name": "its own values"}


def value_sets(found, kind, root, exposure=()):
    """The value sets of one unit in one tree, {key: set}: its own under the key None, and one for each source of an
    Application that names its folder, under the Application's file, kind, name and namespace and the source's place.
    The key says which set of HEAD a set after the commit takes the place of. `found` is applications()'s list.
    Raises Unknown for an input that the door cannot give. An Application in a path that the door gives no agent
    is named by no word of its own (`mute`), and a set with its values is `closed` too."""
    sets, seen = {None: OWN}, collections.Counter()
    for app, file in found:
        for name, namespace, source, every, patched in sources(app):
            if not names_root(source, root):
                continue
            forced = next((k for k in ("helm", "kustomize", "directory", "plugin") if k in source), None)
            if forced == "directory" or (forced in ("helm", "kustomize") and forced != kind):
                continue                # this Application applies the folder's files as they are, or another way
            if kind == "kustomize":
                if forced == "plugin" or patched or source.get("kustomize"):
                    raise Unknown("Kustomize options, a plugin or a patch of an ApplicationSet")
                continue
            meta = app.get("metadata") if isinstance(app.get("metadata"), dict) else {}
            key = json.dumps([file, app.get("kind"), word(meta.get("name")), word(meta.get("namespace"))])
            seen[key] += 1
            secret = hidden_path(file, exposure)
            try:
                one = value_set(name, namespace, source, every, patched, root)
            except Unknown as e:
                raise Unknown("an input that the door cannot give it" if secret else str(e)) from None
            if secret:
                # Its release name and namespace go into the render, as a cluster gives them, and into no word of the
                # report (mute). Its values make the unit closed.
                one.update(name="the values of an Application", mute=True,
                           closed=bool(one["steps"]) or one["flags"] != OWN["flags"])
            else:               # the Application whose values these are, for the unit's apps
                one["app"] = [file] + [v if isinstance(v, str) else None for v in (app.get("kind"), meta.get("name"),
                                                                                    meta.get("namespace"))]
            sets[f"{key}#{seen[key]}"] = one
            if len(sets) > SETS_MOST:
                raise Unknown(f"more than {SETS_MOST} value sets")
    return sets


def set_paths(one):
    "The files of the repository that a value set names."
    return {step[1] if step[0] == "file" else step[2] for step in one["steps"] if step[0] in ("file", "setfile")}


# ---------------------------------------------------------------- rendering

def render(runner, tree, kind, root, one):
    """The stream that a cluster's tool gives for one unit of one tree, or "" when the tree has no such folder."""
    folder = os.path.join(tree, *root.split("/")) if root else tree
    if not is_dir(tree, root):
        return ""
    if kind == "kustomize":
        return runner.run("kustomize", ["build", folder], folder)
    if not is_file(tree, posixpath.join(root, "Chart.yaml")):
        return ""
    args = ["template", one["release"] or release_name(root), folder, "--namespace", one["namespace"] or "default"]
    extra = None
    for step in one["steps"]:
        if step[0] == "file":
            if not is_file(tree, step[1]):
                if step[2]:
                    continue
                raise Failed("a values file that an Application names is not there")
            args += ["--values", os.path.join(tree, *step[1].split("/"))]
        elif step[0] == "setfile":
            if not is_file(tree, step[2]):
                raise Failed("a file parameter that an Application names is not there")
            args += ["--set-file", f"{step[1]}={os.path.join(tree, *step[2].split('/'))}"]
        elif step[0] in ("text", "json"):
            extra = extra or runner.folder("values")
            path = os.path.join(extra, f"{len(os.listdir(extra))}.yaml")
            with open(path, "w", encoding="utf-8") as f:
                f.write(step[1] if step[0] == "text" else json.dumps(step[1]))
            args += ["--values", path]
        else:
            args += [step[1], step[2]]
    return runner.run("helm", args + one["flags"], folder)


def documents(runner, tree, kind, root, one):
    "The documents of one render of one unit, as texts."
    return split_docs(render(runner, tree, kind, root, one))


def head_fault(runner, tree, kind, root, pairs, shut=False):
    """Why the door cannot read what a cluster applies of a unit at HEAD, or None: the unit is not there, or it
    renders with each value set of HEAD, twice the same."""
    loud = runner.quiet
    try:
        for head, _new in pairs:
            runner.quiet = shut or bool(head and head.get("mute"))
            if head and collections.Counter(documents(runner, tree, kind, root, head)) != \
                    collections.Counter(documents(runner, tree, kind, root, head)):
                return "two renders of the same tree differ: a template uses a random or a time function"
    except Failed as e:
        return str(e)
    finally:
        runner.quiet = loud
    return None


def unit_report(runner, trees, kind, root, pairs, shut=False):
    """One unit, rendered at HEAD and after the commit. pairs: [(a value set of HEAD or None, the value set that a
    cluster uses in its place after the commit)]: the unit's own values with themselves, an Application's values at
    HEAD with the same Application's after the commit, and None with the values of an Application that is new. ok:
    the door read what a cluster applies after the commit, and changed holds the objects that differ. broke: the door
    cannot read it after the commit, and it can at HEAD (or the unit is new, and has only None for HEAD): that is the
    commit's doing, and the commit is refused, so that no commit takes a unit out of the render. Neither: the door
    cannot read it at HEAD either, as its own people left it, and its files keep the rules that need no render. shut:
    the unit can read what the door gives no agent, so the report names no object and carries no word of a program's
    error. failed, for answer() alone: the error after the commit, whether the unit's own program had ended well before
    it, and the error at HEAD or None."""
    before_tree, after_tree = trees
    report = {"kind": kind, "root": root or ".", "ok": True, "broke": False, "why": "", "changed": [],
              "closed": shut}
    built = False
    try:
        for head, one in pairs:
            runner.quiet = shut or bool(one.get("mute"))
            new = documents(runner, after_tree, kind, root, one)
            built = True
            try:
                old = documents(runner, before_tree, kind, root, head) if head else []
            except Failed:
                old = []            # nothing that the door reads at HEAD: every object after the commit is new
            gone = collections.Counter(old) - collections.Counter(new)
            came = collections.Counter(new) - collections.Counter(old)
            if not gone and not came:
                continue
            if collections.Counter(documents(runner, after_tree, kind, root, one)) != collections.Counter(new):
                raise Failed("two renders of the same tree differ: a template uses a random or a time function")
            texts = list(gone.elements()) + list(came.elements())
            groups, shown = {}, {}
            for n, doc in enumerate(read_yaml(runner, texts)):
                side = "before" if n < sum(gone.values()) else "after"
                if doc is None and side == "after":
                    raise Failed("the render gives a document that is no object, or that the parser cannot read")
                # The words for an object are the template that helm says it came from, in helm's own first line of
                # the document. Never its kind or its name: a template writes those, and can write there what it read.
                source = SOURCE.match(texts[n]) if kind == "helm" and not runner.quiet else None
                for obj in objects(doc) if doc is not None else []:
                    groups.setdefault(label(obj), {"before": [], "after": []})[side].append(obj)
                    if side == "after":
                        shown.setdefault(label(obj), f"an object of {source.group(1)}" if source else "an object")
            for name, group in sorted(groups.items()):
                report["changed"].append({"object": shown.get(name, "an object"), "set": one["name"], **group})
    except Failed as e:
        head = head_fault(runner, before_tree, kind, root, pairs, shut)
        report.update(ok=False, changed=[], broke=head is None, failed=(str(e), built, head),
                      why=str(e) if head is None else f"its render fails at HEAD too: {head}")
    finally:
        runner.quiet = False
    return report


def tree_files(tree, folder, seen=None):
    """Each file under a folder of a tree as (its path, the path of the file that it is or is a link to, or None for
    a link that ends outside the tree), with the files of each folder that a link names."""
    seen = set() if seen is None else seen
    top = os.path.join(tree, *folder.split("/")) if folder else tree
    root = os.path.realpath(tree)
    for at, dirs, names in os.walk(top):
        for name in names + [d for d in dirs if os.path.islink(os.path.join(at, d))]:
            full = os.path.join(at, name)
            path, real = os.path.relpath(full, tree).replace(os.sep, "/"), os.path.realpath(full)
            if not real.startswith(root + os.sep):
                yield path, None
            elif os.path.isdir(real):
                inner = os.path.relpath(real, root).replace(os.sep, "/")
                yield path, inner       # the link itself, by its own path, also when its folder was walked before
                if inner not in seen:
                    seen.add(inner)
                    for below, its in tree_files(tree, inner, seen):
                        yield path + below[len(inner):], its
            elif os.path.isfile(real):
                yield path, os.path.relpath(real, root).replace(os.sep, "/")


def closed(runner, trees, kind, root, kustomize, pairs, exposure, ends=True):
    """True when a unit can read a path that the door gives no agent (hidden_path: a secret path of the repository,
    or one of the exposure register): a file under a chart's folder or in a Kustomize folder's reach, also through a
    link; a values file or a file parameter that an Application names, also through a link; a link that ends outside
    the tree; or the values of an Application that is itself in such a path. The door renders a closed unit and
    decides on it, its refusal says only "an object" and the form, and its files keep the rules that need no render:
    the door widens nothing there. It is a rule of paths, not of what a file holds: a chart's templates read the
    chart's other templates, files and values whatever the door does (UI-API.md, version 1.126, "What a template can
    read"). ends: also what a Kustomize folder reads from the end of a link alone (Kustomize.reach)."""
    sets = [one for pair in pairs for one in pair if one]
    if any(one.get("closed") for one in sets):
        return True
    root_of = [os.path.realpath(tree) for tree in trees]
    for n, tree in enumerate(trees):
        if kind == "helm":
            folders, files = {root}, set()
        elif root in kustomize[n].files:
            folders, files = kustomize[n].reach(root, ends)
        else:
            folders, files = set(), set()
        named = []
        for path in sorted(files | {p for one in sets for p in set_paths(one)}):
            real = os.path.realpath(os.path.join(tree, *path.split("/")))
            inside = real.startswith(root_of[n] + os.sep)
            named.append((path, os.path.relpath(real, root_of[n]).replace(os.sep, "/") if inside else None))
        seen = set()
        for path, real in named + [x for f in sorted(folders) for x in tree_files(tree, f)]:
            runner.on_time()
            if path in seen:
                continue
            seen.add(path)
            if real is None or hidden_path(path, exposure) or hidden_path(real, exposure):
                return True
    return False


# ---------------------------------------------------------------- the files that a repository generates
#
# A repository can name, in DECLARATION at HEAD, files that its own generator writes from the rest of the tree, such
# as an inventory of what the cluster exposes, which its own checks compare with the tree. A commit through the door
# that changes what such a file says must carry it, or the repository's checks fail (11 November 2026: for about 31
# hours). The box writes each one with the generator as it is at HEAD, on the tree after the commit, and door_targets
# decides: the owner, 12 November 2026, "Me, one card each time (Recommended)". A file that only loses lines (a
# removal) goes with the commit, and every other change of it comes to the owner as the door's card.
#
# The declaration can also name files whose every change is the owner's (owner): the controls of the repository, such
# as the script of a cluster's exposure check, its CronJob and its RBAC, admission policies and their alerts. The box
# gives the objects that each one holds at HEAD (owned), so that door_targets.owner_change also sees a commit that
# writes such an object in another file.

DECLARATION = ".founderizer/door.json"
GEN_PROGRAMS = ("ruby",)        # TREE_PINS: a generator runs one of these, never a program of the repository
GEN_MOST = 4                    # files that a declaration may name
GEN_BYTES = 4 * 2 ** 20         # the largest generated file
GEN_SHOWN = 40                  # lines of a change that the answer shows
OWNER_MOST = 40                 # files that a declaration may give the owner


def declaration(before):
    """(the generated entries, the owner's paths, why) of DECLARATION at HEAD: ([], [], None) when there is none, and
    why when the door cannot follow it. It can follow {generated: [0 to GEN_MOST files], owner: [0 to OWNER_MOST
    paths]}, with at least one file or path and no other key: a key that the door does not know may be a rule that it
    would not keep, so it refuses each commit until a person writes the declaration again."""
    raw = read(before, DECLARATION, most=65536)
    if raw is None:
        if not os.path.lexists(os.path.join(before, *DECLARATION.split("/"))):
            return [], [], None
        raw = b""                       # a link, a folder or a large file: no declaration that the door can follow
    try:
        body = json.loads(raw.decode("utf-8"))
        entries, owner = body.get("generated", []), body.get("owner", [])
        if set(body) - {"generated", "owner"} or not isinstance(entries, list) or not isinstance(owner, list) or \
                len(entries) > GEN_MOST or len(owner) > OWNER_MOST or not (entries or owner) or \
                not all(isinstance(p, str) and safe(p) for p in owner) or len(set(owner)) < len(owner):
            raise ValueError
    except (ValueError, TypeError, AttributeError, RecursionError, UnicodeDecodeError):
        return [], [], (f"{DECLARATION} at HEAD is not {{generated: [0 to {GEN_MOST} files], owner: [0 to "
                        f"{OWNER_MOST} paths]}}, with at least one, and no other key")
    return entries, owner, None


def owner_docs(before):
    "The texts of the documents of each file that DECLARATION at HEAD gives the owner, for the reader's one run."
    _entries, owner, why = declaration(before)
    return [] if why else [text for path in owner if path.lower().endswith((".yaml", ".yml", ".json"))
                           for text in file_docs(read(before, path, most=READ_MAX)) or []]


# The metric names that a rule's expression reads: each name of a vector selector, with the strings, the label
# matchers, the label lists of by, without, on, ignoring, group_left and group_right, the ranges and the offsets taken
# out, and with no function, keyword or number.
PROMQL_STRING = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`[^`]*`')
# The start of each form of PROMQL_STRING with no end: where its reading of a string stops (at its end quote, at a
# backslash before a line break, or at the end of the text)
PROMQL_OPEN = {'"': re.compile(r'"(?:[^"\\]|\\.)*'), "'": re.compile(r"'(?:[^'\\]|\\.)*"), "`": re.compile(r"`[^`]*")}
PROMQL_QUOTE = re.compile(r"[\"'`]")
PROMQL_LISTS = re.compile(r"\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)", re.I)
PROMQL_NAME = re.compile(r"(?<![\w:.])([A-Za-z_:][A-Za-z0-9_:]*)(?![\w:])(?!\s*\()")
PROMQL_WORDS = {"by", "without", "on", "ignoring", "group_left", "group_right", "and", "or", "unless", "bool",
                "offset", "inf", "nan", "atan2", "start", "end", "e"}


def rule_metrics(expr):
    "The metric names that one PromQL expression reads (a superset only where a name is also a keyword)."
    text = strings_out(str(expr))
    text = up_to_last(r"\{[^}]*\}", "}", text)              # label matchers
    text = up_to_last(r"\[[^\]]*\]", "]", text)              # ranges and subqueries
    text = up_to_last(PROMQL_LISTS, ")", text)
    return {m for m in PROMQL_NAME.findall(text) if m.lower() not in PROMQL_WORDS and not m[0].isdigit()}


def up_to_last(pattern, close, text):
    """re.sub(pattern, " ", text) for a pattern whose match ends at its first close mark after its start, read only up
    to the last close mark of text: no match ends after it. Each opening mark after it would read the rest of the
    text again, so that a long text of them took minutes."""
    end = text.rfind(close) + 1
    return re.sub(pattern, " ", text[:end]) + text[end:]


def strings_out(text):
    """PROMQL_STRING.sub(" ", text), in a time that grows as the text does. A quote whose string does not end stops
    its reading at a place (PROMQL_OPEN): each quote of its kind before that place stands in an escape of that
    reading, so it opens no string either, and it is not read again."""
    out, at, i, dead = [], 0, 0, {}
    while True:
        found = PROMQL_QUOTE.search(text, i)
        if found is None:
            return "".join(out) + text[at:]
        j, quote = found.start(), found.group()
        stop = None if j < dead.get(quote, 0) else PROMQL_OPEN[quote].match(text, j).end()
        if stop is not None and text.startswith(quote, stop):
            out += [text[at:j], " "]
            at = i = stop + 1
        else:
            dead[quote], i = max(dead.get(quote, 0), stop or 0), j + 1


def owned(runner, before):
    """[{path, objects, selectors, reads}]: each file that DECLARATION at HEAD gives the owner, with the objects that
    it holds at HEAD, each as door_targets.object_key names it (a prune's key); the selector of each Service of it
    ({namespace, selector}), whose pods a workload with those labels would join; and every name in the expressions of
    each PrometheusRule of it, which a recording rule elsewhere could write in the place of the real series. A file
    that is not there, or that no reader reads, holds none that the door knows: door_targets then sees only a commit
    that changes the file itself. A declaration that the door cannot follow gives nothing here, because generated()
    reports it and the door refuses the commit."""
    import door_targets
    _entries, owner, why = declaration(before)
    out = []
    for path in [] if why else owner:
        docs = read_file(runner, read(before, path, most=READ_MAX)) \
            if path.lower().endswith((".yaml", ".yml", ".json")) else None
        found = [o for doc in docs or [] if isinstance(doc, dict) for o in objects(doc)]
        keys = {door_targets.object_key(o) for o in found}
        selectors, reads, admits = [], set(), []
        for o in found:
            meta = o.get("metadata") if isinstance(o.get("metadata"), dict) else {}
            spec = o.get("spec") if isinstance(o.get("spec"), dict) else {}
            namespace = meta.get("namespace") if isinstance(meta.get("namespace"), str) else ""
            if o.get("kind") == "Service" and o.get("apiVersion") == "v1" and isinstance(spec.get("selector"), dict):
                selectors.append({"namespace": namespace, "selector": {str(k): str(v) for k, v in
                                                                       spec["selector"].items()}})
            if o.get("kind") == "PrometheusRule":
                for group in spec.get("groups") if isinstance(spec.get("groups"), list) else []:
                    for rule in group.get("rules") or [] if isinstance(group, dict) else []:
                        if isinstance(rule, dict) and isinstance(rule.get("expr"), (str, int, float)):
                            reads |= rule_metrics(rule["expr"])
            if o.get("kind") == "NetworkPolicy" and isinstance(spec.get("ingress"), list):
                for rule in spec["ingress"]:
                    for peer in rule.get("from") or [] if isinstance(rule, dict) else []:
                        admits.append(admitted(peer, namespace))
        out.append({"path": path, "objects": sorted(k for k in keys if k), "selectors": selectors,
                    "reads": sorted(reads), "admits": [a for a in admits if a]})
    return out


def admitted(peer, namespace):
    """{namespace, labels} of the pods that one ingress source of a NetworkPolicy admits, or None for an address block:
    namespace '*' for pods of any namespace that its namespaceSelector names (or of each namespace, for {}), and
    labels {} for every pod there. A podSelector with matchExpressions counts by its matchLabels alone: more pods."""
    if not isinstance(peer, dict) or ("podSelector" not in peer and "namespaceSelector" not in peer):
        return None
    pods = peer.get("podSelector") if isinstance(peer.get("podSelector"), dict) else {}
    labels = pods.get("matchLabels") if isinstance(pods.get("matchLabels"), dict) else {}
    where = namespace
    if "namespaceSelector" in peer:
        names = peer["namespaceSelector"] if isinstance(peer["namespaceSelector"], dict) else {}
        named = (names.get("matchLabels") or {}).get("kubernetes.io/metadata.name") \
            if isinstance(names.get("matchLabels"), dict) else None
        where = named if isinstance(named, str) and not names.get("matchExpressions") else "*"
    return {"namespace": where, "labels": {str(k): str(v) for k, v in labels.items()}}


def app_roots(found):
    """[{root, recurse, namespace}]: each folder of the repository that an Application or an ApplicationSet at HEAD
    applies as a source (a plain folder, a Kustomize folder or a chart of the repository), whether it reads the folders
    below it too, and its namespace of destination ('' when it names none or names it from a template)."""
    out = []
    for app, _rel in found:
        for _name, namespace, source, _every, _patched in sources(app):
            root = inside("", source.get("path")) if "chart" not in source else None
            if root is None or "{{" in root:
                continue
            directory = source.get("directory") if isinstance(source.get("directory"), dict) else {}
            out.append({"root": root, "recurse": directory.get("recurse") is True,
                        "namespace": namespace if isinstance(namespace, str) and "{{" not in namespace else ""})
    return out


SOURCE_TOOLS = ("helm", "kustomize", "plugin")       # the fields of a source that give a tool its options


def generator_template(node, depth=0):
    "True for generators of an ApplicationSet with a template of their own, which changes the set's template."
    if depth > 20:
        return True
    if isinstance(node, dict):
        return "template" in node or any(generator_template(v, depth + 1) for v in node.values())
    return isinstance(node, list) and any(generator_template(v, depth + 1) for v in node)


def directory_mode(source):
    """True when a source of an Application names Argo CD's directory type itself, in a form that Argo CD keeps: a
    directory field with recurse: true, an include or an exclude, each as plain text, and no helm, kustomize or
    plugin field. Argo CD then applies the folder's files as they are and looks for no tool. With no such field it
    chooses the tool by what the cluster finds in the folder (a config management plugin that the cluster discovers
    first, then a chart, then Kustomize). A directory field that is empty, or that says recurse: false or other
    fields alone, is no such word: Argo CD's NormalizeSource (util/argo/argo.go, read at v3.2.0) takes a directory
    field that is zero out of the source and keeps only its include and exclude, and the cluster chooses again.
    Jsonnet options alone would be kept too, but they count for nothing here: fewer files are plain."""
    directory = source.get("directory")
    if not isinstance(directory, dict) or any(key in source for key in SOURCE_TOOLS):
        return False
    return directory.get("recurse") is True or any(
        isinstance(directory.get(key), str) and directory[key] and "{{" not in directory[key]
        for key in ("include", "exclude"))


# The options of a source that make Argo CD keep its helm or kustomize field, and so the type that the field names:
# each with a value that is not empty. NormalizeSource (util/argo/argo.go) takes a helm or kustomize field that IsZero
# out of the source, and the cluster then chooses the tool again. IsZero (pkg/apis/application/v1alpha1/types.go, read
# at v3.2.0) counts more options than these; the newer ones are left out, because an older Argo CD does not count them.
TOOL_KEPT = {"helm": {"version": str, "releaseName": str, "values": str, "valueFiles": list, "parameters": list,
                      "fileParameters": list},
             "kustomize": {"namePrefix": str, "nameSuffix": str, "version": str, "namespace": str, "images": list,
                           "commonLabels": dict, "commonAnnotations": dict}}


def tool_named(source):
    """True when a source of an Application names Helm or Kustomize itself, in a form that Argo CD keeps (an option
    of TOOL_KEPT with a value of its type that is not empty and that no generator fills in), and names no plugin.
    Argo CD then renders the folder with that tool and discovers none."""
    if "plugin" in source:
        return False
    for tool, kept in TOOL_KEPT.items():
        options = source.get(tool)
        if isinstance(options, dict) and any(type(options.get(key)) is kind and options[key] and
                                             (kind is not str or "{{" not in options[key])
                                             for key, kind in kept.items()):
            return True
    return False


# Argo CD's filter of a directory source (reposerver/repository/repository.go, read at v3.2.0: findManifests,
# getPotentiallyValidManifestFile): a file's name must match MANIFEST_FILE, and its path from the source's folder must
# not match directory.exclude and must match directory.include, where each is set. Both are globs of gobwas/glob,
# compiled with no separator (util/glob: glob.Match(pattern, text)), so * and ** each take any run of characters, a /
# too, and ? takes any one. The box evaluates a glob of plain characters, * and ?, with groups of two or more such
# choices in braces that hold no braces themselves ({a,b}); a class ([a-z]), an escape, a comma outside braces, an
# empty choice and every other form is a glob that it does not evaluate (glob_forms: None).
MANIFEST_FILE = re.compile(r".*\.(?:yaml|yml|json)")          # and .jsonnet, which any_file keeps out of the pass
GLOB_PLAIN = re.compile(r"[A-Za-z0-9._/*?-]+")
GLOB_PART = re.compile(r"\{([^{}]*)\}|([^{}]+)")
GLOB_MAX, GLOB_FORMS = 200, 64


def glob_forms(pattern):
    """The globs with no braces that one glob of a directory source stands for, or None for one that the box does
    not evaluate."""
    if not isinstance(pattern, str) or not 0 < len(pattern) <= GLOB_MAX:
        return None
    forms, end = [""], 0
    for part in GLOB_PART.finditer(pattern):
        choices = [part.group(2)] if part.group(1) is None else part.group(1).split(",")
        if part.start() != end or part.group(1) is not None and len(choices) < 2 or \
                not all(GLOB_PLAIN.fullmatch(choice) for choice in choices):
            return None
        forms, end = [form + choice for form in forms for choice in choices], part.end()
        if len(forms) > GLOB_FORMS:
            return None
    return forms if end == len(pattern) else None


def glob_match(form, text):
    "True when a glob with no braces (plain characters, * for any run of characters and ? for any one) is all of text."
    p = t = 0
    star = mark = None
    while t < len(text):
        if p < len(form) and form[p] == "*":
            star, mark = p, t
            p += 1
        elif p < len(form) and form[p] in ("?", text[t]):
            p, t = p + 1, t + 1
        elif star is not None:
            mark += 1
            p, t = star + 1, mark
        else:
            return False
    return form[p:].strip("*") == ""


def selects(directory, rel):
    """True when it is certain that a directory source with these fields takes the file at the path rel of its
    folder: the exclude, if any, does not match it and the include, if any, does, each evaluated exactly. A filter
    that is no text or that the box does not evaluate is no proof."""
    for key, wanted in (("include", True), ("exclude", False)):
        if directory.get(key) not in (None, ""):
            forms = glob_forms(directory[key])
            if forms is None or any(glob_match(form, rel) for form in forms) is not wanted:
                return False
    return True


# Why no file of the repository is plain, one name for each rule of plain_files: the words of a read of the sources
# (source_report), which so says what must change before a key record of the owner's passes.
UNREAD = "the file holds an Application that the parser cannot read"
LOOSE = ("a templatePatch, a generator with a template of its own or a source hydrator can change the source in the "
         "cluster")
VALUES_NAME = "the name of a values file is a template or no text, so only the cluster knows the file"
NO_PATH = "the path of the source is a template, missing or no path of the repository, so only the cluster knows it"
PLUGIN = "the source names a plugin, and Argo CD gives a plugin the whole repository"
NO_TYPE = ("the source names no type in a form that Argo CD keeps, so the cluster chooses the tool, and can choose a "
           "plugin")
TOP_FOLDER = "the source gives the whole repository to Helm or Kustomize"


def plain_files(apps, links, paths, why=None):
    """{path: True when a cluster applies this file of the commit as it is}: an Application or an ApplicationSet of
    the tree after the commit applies its folder as a source that names the directory type itself (directory_mode:
    a plain directory source) and that takes this file for certain (its name, its folder or recurse: true, and the
    source's include and exclude as Argo CD evaluates them: selects), and no other source of either tree (a source
    of HEAD can still be the cluster's) can render it another way. Two kinds of source can. One that names Helm or
    Kustomize itself in a form that Argo CD keeps (tool_named) can move each object of its folder and of the
    folders below it to another namespace than the one that the object writes (kustomize.namespace, a chart's
    values). And one that names no type that Argo CD keeps (no field, a field that NormalizeSource takes out, a
    plugin) leaves the tool to the cluster, which can discover a config management plugin for it: Argo CD gives a
    plugin the whole repository, so such a source of ANY folder can read this file and write its objects elsewhere,
    and no file of the repository is plain while one is there. So door_targets passes an owner's
    key record only in a file with this mark (store_key_place). A source whose path only a cluster knows (a
    template's, none, one that is no path of the repository) can be a source of any folder whatever type it names,
    with a filter of its own: no file is plain then. A
    templatePatch, a generator with a template of its own, a source hydrator and an Application that the parser
    cannot read can each be such a source of any folder: no file is plain then. A chart of a helm repository
    applies no folder, and a source that is a reference alone (a ref, with no path and no chart) among several
    sources applies nothing. Both still read files as their values (named_values: helm.valueFiles and
    helm.fileParameters), so those are read before each skip, for every source of either tree: a file that a
    source names as its values from another source ($<ref>/<path>) is not plain, under each path at which a link
    shows it, because a chart can write what the file holds into another namespace; and a name that holds a
    template, or that is no text, is a file that only a cluster knows, so no file is plain then (the template counts
    in the name as it is written: chart_values cleans the path first, and apps/{{folder}}/../x names any file).
    The door reads no repoURL here: a source of another git repository counts as one of
    this repository. Argo CD ignores spec.source when spec.sources is not empty (GetSources in
    pkg/apis/application/v1alpha1/types.go), so beside any spec.sources but none, null and an empty list the single
    source makes no file plain; it is still read as a source wherever that takes the mark away, which refuses more
    and never less. apps: applications() of each tree,
    HEAD first. links: the links of the tree, under which a source can name the folder by another path.
    The mark reads the Applications alone. That a chart or a Kustomize folder holds the file is the units' word (a
    cluster finds those by the folder's own files, with no field of the source), and an .argocd-source file is
    any_file's: door_targets asks for all three.
    The assumption that stays, which no reading of the repository can lift: an Application that the repository does
    not hold (one of another repository, or one that a person made in the cluster) can apply the folder in its own
    way. The door reads no cluster, so it sees none of them.
    why: a list that takes, for each place that leaves no file plain, {app: the object or None, file, i: which of
    sources(app) or None, rule: one of the words above}. It changes nothing in what this function says."""
    moved, plain, valued = set(), [], set()

    def note(rule, app, rel, i=None):
        if why is not None:
            why.append({"app": app, "file": rel, "i": i, "rule": rule})
    for n, (found, unread) in enumerate(apps):
        if unread:
            moved.add("*")
            note(UNREAD, None, unread)
        for app, rel in found:
            spec = app.get("spec") if isinstance(app.get("spec"), dict) else {}
            loose = app.get("kind") == "ApplicationSet"
            if loose:
                template = spec.get("template") if isinstance(spec.get("template"), dict) else {}
                loose = bool(spec.get("templatePatch")) or generator_template(spec.get("generators"))
                spec = template.get("spec") if isinstance(template.get("spec"), dict) else {}
            if loose or "sourceHydrator" in spec:
                moved.add("*")
                note(LOOSE, app, rel)
                continue
            # sources() gives spec.source first, when it is an object. Beside a spec.sources that Argo CD can use
            # (all but none, null and an empty list) it is ignored there: it proves no file plain, and only vetoes, as
            # a source that takes the mark away: that refuses more and never less
            several = spec.get("sources") not in (None, [])
            for i, (_name, _namespace, source, _every, _patched) in enumerate(sources(app)):
                single = i == 0 and isinstance(spec.get("source"), dict)
                # the files that the source takes as its values, BEFORE the skips below: a chart of a helm
                # repository applies no folder, but it reads a manifest of a plain folder as its values, and can
                # write what the file holds into another namespace. A name with a template, and one that is no
                # text, is a file that only a cluster knows; a name of another source ($ref/path) is that file
                for value in named_values(source):
                    if not isinstance(value, str) or "{{" in value:
                        moved.add("*")
                        note(VALUES_NAME, app, rel, i)
                    elif value.startswith("$"):
                        valued.add(inside("", value[1:].partition("/")[2]))
                chart = source.get("chart")
                if isinstance(chart, str) and chart and "{{" not in chart:
                    continue            # a chart of a helm repository: a source of no folder
                if "path" not in source and "chart" not in source and isinstance(source.get("ref"), str) and \
                        source["ref"] and "{{" not in source["ref"] and \
                        not any(key in source for key in SOURCE_TOOLS) and not single:
                    # a reference alone among several sources, whose files the others take as values: it applies
                    # none. As the one source, Argo CD does not use the ref, and the source is the top folder's.
                    # A name that is a template can come out empty: then it is a source with no path
                    continue
                # the path as it is written: a template counts BEFORE inside() cleans the path, because normpath
                # takes a template's part away with the .. after it (apps/{{folder}}/../core/app), and Argo CD
                # fills the template in first
                raw = source.get("path")
                root = None if isinstance(raw, str) and "{{" in raw else inside("", raw)
                if root is None:
                    # a path that only a cluster knows: a source of any folder, whatever type it names, also the
                    # directory type, whose filter the door cannot lay on a folder that it does not know
                    moved.add("*")
                    note(NO_PATH, app, rel, i)
                elif directory_mode(source):
                    if "chart" not in source and n == len(apps) - 1 and not (single and several):
                        plain.append((root, source["directory"]))
                elif tool_named(source):                # Helm or Kustomize by the source's word: its own folder's
                    moved.add(root)
                    if root == "":                      # reached(): the top folder's covers every file
                        note(TOP_FOLDER, app, rel, i)
                else:           # no type that Argo CD keeps: the cluster can discover a plugin, which gets every file
                    moved.add("*")
                    note(PLUGIN if "plugin" in source else NO_TYPE, app, rel, i)

    def reached(root, at):
        return root in ("*", "") or at == root or at.startswith(root + "/")

    def applied(root, directory, at):
        folder, _, name = at.rpartition("/")
        if not MANIFEST_FILE.fullmatch(name) or folder != root and not (
                directory.get("recurse") is True and (root == "" or folder.startswith(root + "/"))):
            return False
        return selects(directory, at[len(root) + 1:] if root else at)
    out = {}
    for path in paths:
        every = [path] + also_at(links, path)
        out[path] = not any(reached(root, at) for root in moved for at in every) and \
            not any(at in valued for at in every) and \
            any(applied(root, directory, at) for root, directory in plain for at in every)
    return out


def named_values(source):
    """Each file that a source of an Application names as its values, as it is written: the items of
    helm.valueFiles and the path of each item of helm.fileParameters that has one. A field that is no list and a
    file parameter that is no object come as None, and an item of the value files or a path that is no text as it
    is: plain_files reads each name that is no text as a file that only a cluster knows."""
    helm = source.get("helm") if isinstance(source.get("helm"), dict) else {}
    files, params = helm.get("valueFiles"), helm.get("fileParameters")
    out = [] if files is None else list(files) if isinstance(files, list) else [None]
    for one in [] if params is None else params if isinstance(params, list) else [None]:
        if not isinstance(one, dict):
            out.append(None)
        elif one.get("path") is not None:
            out.append(one["path"])
    return out


def chart_values(found, exposure=()):
    """[{path, source}]: each path of the repository that a source of an Application takes as its values at HEAD from
    another source (each $<ref>/<path> of its valueFiles and fileParameters, with a template's {{ }} as a *), with
    that source's repoURL, path, chart and targetRevision (None for none, ? for one that is no text), and the
    Application's file, kind, name and namespace (app, as value_sets names it; None in a path that the door gives no
    agent). Unless a unit of the door rendered that source's chart whole, its chart is
    one that the door does not render (of a helm repository, or of another git repository), so the door reads such a
    file as values whatever it holds (door_targets: the rule of references to Secrets)."""
    out = {}
    for app, rel in found:
        meta = app.get("metadata") if isinstance(app.get("metadata"), dict) else {}
        key = None if hidden_path(rel, exposure) else \
            [rel] + [v if isinstance(v, str) else None for v in (app.get("kind"), meta.get("name"),
                                                                 meta.get("namespace"))]
        for _name, _namespace, source, _every, _patched in sources(app):
            helm = source.get("helm") if isinstance(source.get("helm"), dict) else {}
            named = [v for v in helm.get("valueFiles") or [] if isinstance(v, str)] if \
                isinstance(helm.get("valueFiles"), list) else []
            named += [p.get("path") for p in helm.get("fileParameters") or [] if isinstance(p, dict)
                      and isinstance(p.get("path"), str)] if isinstance(helm.get("fileParameters"), list) else []
            given = {k: source[k] for k in ("repoURL", "path", "chart") if isinstance(source.get(k), str)}
            revision = source.get("targetRevision")
            given["targetRevision"] = revision if revision is None or isinstance(revision, str) else "?"
            for value in named:
                if value.startswith("$"):
                    path = inside("", value[1:].partition("/")[2])
                    if path:
                        entry = {"path": re.sub(r"\{\{.*?\}\}", "*", path), "source": given, "app": key}
                        out[json.dumps(entry, sort_keys=True)] = entry
    return [out[k] for k in sorted(out)]


MANIFEST_NAMES = (".yaml", ".yml", ".json", ".jsonnet", ".libsonnet")     # door_targets.MANIFEST_ENDS


def files_generator(node, depth=0):
    "True for generators of an ApplicationSet with a git files generator, whose glob can match a file of any name."
    if depth > 20:
        return True
    if isinstance(node, dict):
        git = node.get("git")
        return isinstance(git, dict) and "files" in git or any(files_generator(v, depth + 1) for v in node.values())
    return isinstance(node, list) and any(files_generator(v, depth + 1) for v in node)


def outside_files(source):
    """True when a source names files of this repository as its values by its own path (valueFiles that are no
    $ref/ path, and fileParameters) outside its folder, or by a path that only a cluster knows."""
    helm = source.get("helm") if isinstance(source.get("helm"), dict) else {}
    named = (helm.get("valueFiles") if isinstance(helm.get("valueFiles"), list) else [helm.get("valueFiles")]) + \
        [p.get("path") if isinstance(p, dict) else p for p in (helm.get("fileParameters") if
                                                               isinstance(helm.get("fileParameters"), list) else
                                                               [helm.get("fileParameters")])]
    root = source.get("path")
    for value in named:
        if value is None or isinstance(value, str) and value.startswith("$"):
            continue
        if not isinstance(value, str) or not isinstance(root, str) or "{{" in value or "{{" in root:
            return True
        folder, path = inside("", root), inside(inside("", root) or "", value)
        if path is not None and folder not in ("", None) and not path.startswith(folder + "/"):
            return True
    return False


ARGOCD_SOURCE = re.compile(r"\.argocd-source(?:-[^/]*)?\.ya?ml", re.I)     # as door_targets.ARGOCD_SOURCE
# the keys of a kustomization that name the config of a function or a plugin, which can read a file that Kustomize.reach
# never opens (it takes each text of a kustomization as a path, and does not read what a config at that path names)
KUSTOMIZE_CONFIGS = ("generators", "transformers", "configurations")
# The kustomize options of an Application's source that name no file (Argo CD's ApplicationSourceKustomize): its
# components and a patch with a path name files that Kustomize reads and that no unit of the box reaches
KUSTOMIZE_NO_FILE = {"namePrefix", "nameSuffix", "images", "replicas", "commonLabels", "commonAnnotations",
                     "commonAnnotationsEnvsubst", "forceCommonLabels", "forceCommonAnnotations", "namespace", "version",
                     "kubeVersion", "apiVersions", "labelWithoutSelector", "labelIncludeTemplates", "patches"}
# Argo CD's group as a word of its own: an Application's apiVersion, or a part that a template joins (printf
# "%s.io/v1alpha1" "argoproj"), but not an annotation's argocd.argoproj.io/ prefix
ARGO_GROUP = re.compile(rb"(?<![\w.-])argoproj(?![\w-])", re.I)
PACKED_MAX = 64 * 1024 * 1024       # what the box unpacks of one packed chart to look for that word


def names_files(kustomize):
    """True for an Application's kustomize options that can name a file: components, a patch with a path, and each
    option that the box does not know."""
    if not isinstance(kustomize, dict):
        return True
    patches = kustomize.get("patches")
    return bool(set(kustomize) - KUSTOMIZE_NO_FILE) or patches is not None and not (
        isinstance(patches, list) and all(isinstance(p, dict) and "path" not in p for p in patches))


def renders_applications(tree, kustomize):
    """True when a chart or a Kustomize folder of a tree can make an Application that the box does not read
    (application_texts reads files of a manifest's name): a file of a chart's folder (Chart.yaml in it or above it),
    in a packed chart too, or a file of another name that a kustomization reaches, holds Argo CD's group as a word."""
    for folder, dirs, names in os.walk(tree):
        dirs[:] = [d for d in dirs if d != ".git" and not os.path.islink(os.path.join(folder, d))]
        rel = os.path.relpath(folder, tree).replace(os.sep, "/")
        rel = "" if rel == "." else rel
        if not chart_roots([tree], posixpath.join(rel, "x")):
            continue
        for name in names:
            data = read(tree, posixpath.join(rel, name), most=TAR_MAX)
            if data is None:
                continue
            if name.lower().endswith((".tgz", ".tar.gz")):
                try:
                    data = zlib.decompressobj(47).decompress(data, PACKED_MAX)
                except zlib.error:
                    continue
            if ARGO_GROUP.search(data):
                return True
    for root in kustomize.files if kustomize is not None else ():
        for path in kustomize.reach(root)[1]:
            if not path.lower().endswith(APP_FILES) and ARGO_GROUP.search(read(tree, path, most=TAR_MAX) or b""):
                return True
    return False


def any_file(trees, apps, links, lost, kustomize=()):
    """True when a tool of a cluster can read a file of the repository of any name outside the charts and the
    Kustomize folders that hold or name it, in either tree: a jsonnet file (importstr reads any file of the
    repository), the source of a plugin (Argo CD gives a plugin the whole repository), an ApplicationSet whose
    templatePatch the door cannot follow, one with a git files generator, a folder that an Application applies with
    no filter of endings (directory.disableExtensionFilter), an Application that the parser cannot read, a link with
    a manifest's name to a file of another name, and, where the box cannot give a chart its value sets (lost), a
    source's own value files outside its folder, a kustomization with generators, transformers or configurations
    (their configs name files that no reach of the box opens), an .argocd-source file, which Argo CD merges into a
    source (its helm.valueFiles can name any file), an Application's kustomize options that name a file (its
    components, a patch's path), and a chart or a Kustomize folder that can make an Application that the box does not
    read (renders_applications: an app of apps, whose value files no list of the box holds). Where it is False, a
    file of another name than a manifest's that no unit reads and no source takes as its values is read by no tool of
    a cluster (door_targets: check 1 of the rule of references to Secrets)."""
    return any_file_rule(trees, apps, links, lost, kustomize) is not None


def any_file_rule(trees, apps, links, lost, kustomize=()):
    """The first of the reasons of any_file, as (the reason, its file where there is one), or None for a tree with
    none of them."""
    for found, unread in apps:
        for app, rel in found:
            spec = app.get("spec") if isinstance(app.get("spec"), dict) else {}
            every = [s for _n, _ns, s, _e, _p in sources(app)]
            if app.get("kind") == "ApplicationSet" and (spec.get("templatePatch") or
                                                        files_generator(spec.get("generators"))) or \
                    any("plugin" in s or isinstance(s.get("directory"), dict) and
                        "disableExtensionFilter" in s["directory"] or lost and outside_files(s) or
                        "kustomize" in s and names_files(s["kustomize"]) for s in every):
                return ("an Application or an ApplicationSet can read a file that the door cannot follow (a plugin, a "
                        "templatePatch, a git files generator, a folder with no filter of endings, a values file "
                        "outside its folder, or Kustomize options that name a file)", rel)
        if unread:
            return UNREAD, unread
    for link, names in links:
        if link.lower().endswith(MANIFEST_NAMES) and not names.lower().endswith(MANIFEST_NAMES):
            return "a link with a manifest's name leads to a file of another name", link
    for one in kustomize:
        for root, doc in one.docs.items():
            if isinstance(doc, dict) and any(key in doc for key in KUSTOMIZE_CONFIGS):
                # its file and not its folder: no rule of a hidden path knows _config/Secrets alone
                return "a kustomization has generators, transformers or configurations", one.files[root]
    for tree in trees:
        for folder, dirs, names in os.walk(tree):
            dirs[:] = [d for d in dirs if d != ".git" and not os.path.islink(os.path.join(folder, d))]
            for name in names:
                if name.lower().endswith((".jsonnet", ".libsonnet")) or ARGOCD_SOURCE.fullmatch(name):
                    return ("a jsonnet file or an .argocd-source file",
                            os.path.relpath(os.path.join(folder, name), tree).replace(os.sep, "/"))
    if any(renders_applications(tree, one) for tree, one in zip(trees, list(kustomize) or [None] * len(trees))):
        return "a chart or a Kustomize folder can make an Application, which the door does not read", None
    return None


# The YAML tags of a commit's files (the coordinator of the DevOps plan, 16 November 2026): a tag outside YAML's core
# schema can make a reader build an object of its own program, as Psych's !ruby/object and PyYAML's !!python/object
# do, and the generator of a declaration, the repository's checks and its people's tools are such readers. The pinned
# Ruby's parser reads each YAML file of the commit, builds no object, and gives each tag as the parser resolves it (a
# %TAG directive, the !! shorthand and an escaped character included), and each %TAG directive. door_targets refuses
# the commit (tag_refusal), and the box runs no generator on its tree. A file that the parser cannot read gives
# "unread": no reader of that grammar builds an object from it, and door_targets still reads its text.
YAML_NAMES = (".yaml", ".yml", ".json")
TAG_SCAN = r"""
require "json"
require "psych"
core = %w[str int float bool null seq map].map { |name| "tag:yaml.org,2002:#{name}" }
out = {}
ARGV.each do |path|
  found = []
  begin
    Psych.parse_stream(File.binread(path).force_encoding("UTF-8")).each do |node|
      if node.is_a?(Psych::Nodes::Document)
        found << "%TAG" unless node.tag_directives.empty?
      elsif node.respond_to?(:tag) && node.tag && !core.include?(node.tag)
        found << node.tag
      end
    end
    out[path] = {"tags" => found.uniq.first(20)}
  rescue Psych::Exception, ArgumentError, EncodingError => e
    out[path] = {"unread" => e.class.name}
  end
end
puts JSON.generate(out)
"""


def yaml_tags(runner, tree, paths):
    """{path: {tags: [the tags outside the core schema, and %TAG]} or {unread: why}} of these files of a tree, from
    the pinned Ruby's parser (TAG_SCAN), or None when the box cannot read them: no pinned Ruby yet, or a run that
    failed. door_targets then reads only the text of each file."""
    paths = [p for p in paths if p.lower().endswith(YAML_NAMES)]
    program = tree_tool_path("ruby")
    if not paths or not os.access(program, os.X_OK):
        return None if paths else {}
    runner.tools.setdefault("yaml-tags", [program] + TREE_FLAGS["ruby"] + ["-e", TAG_SCAN])
    try:
        said = json.loads(runner.run("yaml-tags", ["--"] + paths, cwd=tree))
    except (Failed, ValueError, RecursionError):
        return None
    if not isinstance(said, dict) or set(said) != set(paths):
        return None
    return {p: {"tags": [t for t in v["tags"] if isinstance(t, str)][:20]} if isinstance(v.get("tags"), list) else
            {"unread": str(v.get("unread"))[:80]} for p, v in said.items() if isinstance(v, dict)}


def generated(runner, before, after, stop=None):
    """[{path, rules, status, why, content, added, gained, removed}]: each file that DECLARATION at HEAD names,
    written again by its generator on the tree after the commit. status: same (no change), removes (it only loses
    lines: each line of the new file is a line of HEAD's, as often), changes (any other change: content, the first
    GEN_SHOWN lines that it gains in added, how many it gains and loses), or failed (no file came: never a commit
    without it). An inventory that gives each entry a digest of what it says, as the exposure inventory does, loses
    lines only when entries leave it: an entry that narrows changes its digest line, and so is a change too, and so is
    a line that moves. The
    generator's rules (rules: the generator, the check and their inputs) are taken from HEAD, and HEAD's file is read
    before the run: copy_tree's hard links make the trees share each file that the commit leaves alone. stop: why the
    box runs no generator on this tree (a YAML tag in the commit, yaml_tags), and each file is failed with it."""
    entries, _owner, why = declaration(before)
    if why:
        return [{"path": DECLARATION, "rules": [], "status": "failed", "why": why}]
    out = []
    for entry in entries:
        entry = entry if isinstance(entry, dict) else {}
        path, run, rules = entry.get("path"), entry.get("run"), entry.get("rules") or []
        item = {"path": path if isinstance(path, str) else "", "rules": rules if isinstance(rules, list) else []}
        if safe(path) is None or not isinstance(run, list) or not run or run[0] not in GEN_PROGRAMS or \
                not all(safe(a) for a in run[1:]) or not isinstance(rules, list) or not all(safe(r) for r in rules):
            out.append(dict(item, status="failed", why=f"an entry of {DECLARATION} at HEAD is not "
                                                       f"{{path, run: [ruby, paths], rules: [paths]}}"))
            continue
        tool = run[0]
        rules = item["rules"] = rules + [a for a in run[1:] if a not in rules]   # the generator's own script is a rule
        if stop:
            out.append(dict(item, status="failed", why=stop))
            continue
        if tool not in runner.tools:
            program = tree_tool_path(tool)
            if not os.access(program, os.X_OK):
                out.append(dict(item, status="failed", why=f"the pinned {tool} is not on the door yet"))
                continue
            runner.tools[tool] = [program] + TREE_FLAGS.get(tool, [])
        old = read(before, path, most=GEN_BYTES)
        work = os.path.join(runner.scratch, f"generate-{len(out) + 1}")
        try:
            copy_tree(after, work)
            for rule in rules:
                put(work, rule, read(before, rule, most=GEN_BYTES), "100644")
            put(work, path, None, "100644")             # the generator makes a new file, never through a link
            runner.run(tool, run[1:], cwd=work)
            new = read(work, path, most=GEN_BYTES)
        except Failed as e:
            out.append(dict(item, status="failed", why=str(e)))
            continue
        except OSError as e:
            out.append(dict(item, status="failed", why=f"the box could not copy the tree ({e.__class__.__name__})"))
            continue
        if new is None:
            out.append(dict(item, status="failed", why=f"the generator wrote no {path}"))
            continue
        if new == old:
            out.append(dict(item, status="same"))
            continue
        lines_old, lines_new = (old or b"").splitlines(), new.splitlines()
        added = collections.Counter(lines_new) - collections.Counter(lines_old)
        removed = collections.Counter(lines_old) - collections.Counter(lines_new)
        left, shown = collections.Counter(added), []
        for line in lines_new:
            if left[line] > 0 and len(shown) < GEN_SHOWN:
                left[line] -= 1
                shown.append(line.decode("utf-8", "replace"))
        out.append(dict(item, status="removes" if old is not None and only_loses(lines_old, lines_new) else "changes",
                        content=base64.b64encode(new).decode(), added=shown, gained=sum(added.values()),
                        removed=sum(removed.values())))
    return out


def only_loses(old, new):
    "True when the lines `new` are the lines `old` with some taken out, in the same order."
    at = iter(old)
    return all(any(line == was for was in at) for line in new)


# ---------------------------------------------------------------- the ExternalSecrets of the tree at HEAD

SECRET_WORD = "externalsecret"
PLAIN_KIND = re.compile(r"[A-Za-z][A-Za-z0-9]*")
KIND_LINE = re.compile(r"^([ \t]*(?:-[ \t]+)*)[\"']?kind[\"']?[ \t]*:(.*)$", re.M)
ITEMS_LINE = re.compile(r"^([ \t]*)[\"']?items[\"']?[ \t]*:", re.M)
TEMPLATE_LINE = re.compile(r"^[ \t]*(?:-[ \t]+)*\{\{", re.M)
TEXT_ESCAPE = re.compile(r"\\[uUx]")
LINE_JOIN = re.compile(r"\\\r?\n[ \t]*")


def makes_secret(text, yaml_name=True):
    """True when a text that the parser does not read as an object can make an ExternalSecret (Felix, 21 December
    2026): it holds the word, in any case and also over a joined line, or an escape that can write it; and for a
    YAML text, the kind of its lowest indent is no plain word (a template, a quoted or an empty value), or it holds
    templates and no kind at all; or it is a list, with an items key that is no deeper than that kind: Kubernetes
    applies a list's items and not the list (door_targets.listed_objects), and the kind of an item, or all the
    items, can come from a value. A chart's template of another kind is none of them, also with items deeper in
    it."""
    if SECRET_WORD in LINE_JOIN.sub("", text).lower() or TEXT_ESCAPE.search(text):
        return True
    if not yaml_name:
        return False
    kinds = [(len(m.group(1).expandtabs()), re.sub(r"[ \t]#.*", "", m.group(2)).strip())
             for m in KIND_LINE.finditer(text)]
    if not kinds:
        return "{{" in text
    top = min(col for col, _value in kinds)
    if any(len(m.group(1).expandtabs()) <= top for m in ITEMS_LINE.finditer(text)):
        return True
    return any(col == top and not PLAIN_KIND.fullmatch(value) for col, value in kinds)


def secret_named(o):
    """One object of a file at HEAD: None for one that is no ExternalSecret, [group, namespace, name] for one ("" for
    no namespace of its own), and False for one that can be any: a kind that is no plain word, or an ExternalSecret
    whose apiVersion, namespace or name is no plain text."""
    kind = o.get("kind")
    if kind is None:
        return None
    if not isinstance(kind, str) or not PLAIN_KIND.fullmatch(kind):
        return False
    if kind.lower() != SECRET_WORD:
        return None
    meta = o.get("metadata") if isinstance(o.get("metadata"), dict) else {}
    version, name = o.get("apiVersion"), meta.get("name")
    namespace = "" if meta.get("namespace") is None else meta.get("namespace")
    if not all(isinstance(x, str) for x in (version, namespace, name)) or not name or \
            braces([version, namespace, name]):
        return False
    return [version.rpartition("/")[0].lower(), namespace, name]


def head_secrets(runner, tree, stops=None):
    """[[group, namespace, name]] of each ExternalSecret in the .yaml, .yml and .json files of a whole tree, sorted, or
    None when a file of them can hold one that the box does not read: a file over READ_MAX, one that is no UTF-8, a
    file with a document that the parser does not read as an object and whose text can make one (makes_secret, on
    the whole file), an object that can be any (secret_named), and a YAML object with no kind beside a line that
    starts with a template. A JSON file is read as JSON with each key once. A link that leaves the tree is no file
    of it. door_targets gives a key record's new object its pass only where none of them has its group, namespace
    (or none) and name.
    stops: a list that takes (the file, why) of each file that makes it None, so that the reading goes on and names
    them all (source_report); the answer is None all the same."""
    import door_targets
    root, streams, docs = os.path.realpath(tree), [], []

    def once(pairs):
        found = dict(pairs)
        if len(found) != len(pairs):
            raise ValueError("a key twice")
        return found

    def stopped(rel, rule):
        "True when this file ends the reading: with a list of stops, the file goes there and the reading goes on."
        if stops is None:
            return True
        stops.append((rel, rule))
        return False
    for folder, dirs, names in os.walk(tree):
        dirs[:] = sorted(d for d in dirs if d != ".git" and not os.path.islink(os.path.join(folder, d)))
        for name in sorted(names):
            if not name.lower().endswith(YAML_NAMES):
                continue
            real = os.path.realpath(os.path.join(folder, name))
            if not real.startswith(root + os.sep) or not os.path.isfile(real):
                continue
            rel = os.path.relpath(os.path.join(folder, name), tree).replace(os.sep, "/")
            if os.path.getsize(real) > READ_MAX:
                if stopped(rel, f"the file is over {READ_MAX // 1024} KiB"):
                    return None
                continue
            with open(real, "rb") as f:
                data = f.read()
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                if stopped(rel, "the file is no UTF-8 text"):
                    return None
                continue
            if name.lower().endswith(".json"):
                try:
                    docs.append((rel, text, json.loads(text, object_pairs_hook=once), False))
                except (ValueError, RecursionError):
                    docs.append((rel, text, None, False))
                continue
            parts = file_docs(data)
            if parts is None:
                docs.append((rel, text, None, True))    # a stream that no reader splits: read as one text
            else:
                streams.append((rel, text, parts))
    read_yaml(runner, [part for _rel, _text, parts in streams for part in parts])   # one run of helm for the tree
    for rel, text, parts in streams:
        objects_read = read_yaml(runner, parts)
        if any(doc is None for doc in objects_read):
            # A chart's template is judged whole: a line of a template alone between two marks is no object, and
            # no kind either, in a file whose other documents name theirs.
            docs.append((rel, text, None, True))
        docs += [(rel, part, doc, True) for part, doc in zip(parts, objects_read) if doc is not None]
    found = set()
    for rel, text, doc, yaml_name in docs:
        if not isinstance(doc, dict):
            if makes_secret(text, yaml_name) and \
                    stopped(rel, "the parser does not read the file, and its text can make an ExternalSecret"):
                return None
            continue
        if yaml_name and "kind" not in doc and TEMPLATE_LINE.search(text):
            if stopped(rel, "an object of the file has no kind beside a line that starts with a template"):
                return None
            continue
        for o in door_targets.listed_objects(doc):
            named = secret_named(o)
            if named is False:
                if stopped(rel, "an object of the file has a kind, a namespace or a name that the door cannot read, "
                                "so it can be any ExternalSecret"):
                    return None
            elif named:
                found.add(tuple(named))
    return None if stops else [list(key) for key in sorted(found)]


# ---------------------------------------------------------------- the sources of the Applications (door_targets.decide_sources)
#
# 22 December 2026. A key record of the owner's passes only in a tree where every source of every Application names its
# type (plain_files), and a cluster's Applications often name a path alone. The box reads which ones do not, and types
# them itself: the caller gives names of Applications and no text, and the box adds to a source the one field that
# makes Argo CD keep the tool that it chooses today for that folder when no plugin takes it. Read at Argo CD v3.2.0
# (reposerver/repository/repository.go GetAppSourceType, util/app/discovery/discovery.go): with no type named, a
# plugin that a cluster discovers comes first; then the names of the folder's own files, where one that ends in
# Chart.yaml is Helm's and one of KUSTOMIZATIONS is Kustomize's; and with neither, the folder is a plain directory. An
# include of '*' takes each file that no include takes (glob.Match with no separator), and a release name that is the
# Application's own name is the one that Argo CD gives a chart with none. So nothing that the cluster applies changes,
# unless a plugin takes the folder today: that no file of the repository can say, and the call that brings the change
# to the cluster asks the cluster itself (door_targets.SOURCE_WORKFLOW).
# What the read gives is the form of each source: its path, the names of its options, and which rule stops the pass.
# Never the value of an option (a chart's inline values can hold a secret), an address of a repository, or another
# line of a file.

SOURCE_TEXT = re.compile(r"[A-Za-z0-9._{}/*?,@+ -]{0,300}")     # a path, a name or a glob as the read may print it
SOURCE_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,52}")           # a release's name: Helm takes 53 characters
KUSTOMIZE_KEYS = {"namePrefix", "nameSuffix", "images", "replicas", "commonLabels", "commonAnnotations",
                  "commonAnnotationsEnvsubst", "forceCommonLabels", "forceCommonAnnotations", "namespace", "patches",
                  "components", "version", "labelWithoutSelector", "labelIncludeTemplates", "kubeVersion",
                  "apiVersions", "ignoreMissingComponents"}
SOURCE_OPTIONS = {"helm": HELM_KEYS, "kustomize": KUSTOMIZE_KEYS, "plugin": {"name", "env", "parameters"}}
SOURCE_FIELDS = {"repoURL", "path", "targetRevision", "directory"}      # all that a source may hold to be typed
STOPS_MOST = 500                    # files that one read of the sources names
EDITS_MOST = 200                    # places of a file where the new lines are tried


class Held(Exception):
    "A source that the box does not type: its words say why."


def said_text(value):
    "A path, a name or a glob of a source as the read prints it, or words for another one."
    return value if isinstance(value, str) and SOURCE_TEXT.fullmatch(value) else "another text"


def same(a, b):
    "True for two documents that are the same, where 1 and true are not."
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def source_view(source, repo, revisions):
    "The form of one source of an Application, with no value of an option and no address of a repository."
    import door_targets
    view = {"repository": "this" if door_targets.same_repository(source.get("repoURL"), repo) else "another",
            "revision": "this" if (source.get("targetRevision") or "") in revisions else "another"}
    if "path" in source:
        view["path"] = said_text(source["path"])
    for key in ("chart", "ref"):
        if key in source:
            view[key] = True
    if "directory" in source:
        directory = source["directory"]
        view["directory"] = {
            key: value if isinstance(value, bool) else said_text(value) if key in ("include", "exclude") else "set"
            for key, value in directory.items() if key in ("recurse", "include", "exclude", "jsonnet",
                                                           "disableExtensionFilter")} \
            if isinstance(directory, dict) else "another form"
    for tool, known in SOURCE_OPTIONS.items():
        if tool in source:
            options = source[tool]
            view[tool] = sorted({key if key in known else "another option" for key in options}) \
                if isinstance(options, dict) else "another form"
    return view


def source_type(tree, app, source, repo, revisions):
    """Type one source of an Application in place, as Argo CD types it today with no plugin: (the field after which
    the new lines go, those lines). Held where the source or its folder says anything else than that."""
    import door_targets
    if set(source) - SOURCE_FIELDS:
        raise Held("the source has another field than repoURL, path, targetRevision and directory")
    if not door_targets.same_repository(source.get("repoURL"), repo) or \
            (source.get("targetRevision") or "") not in revisions:
        raise Held("the source is of another repository or another branch, whose folder the door does not read")
    root = inside("", source["path"])
    parts = root.split("/") if root else []
    if any(os.path.islink(os.path.join(tree, *parts[:n])) for n in range(1, len(parts) + 1)):
        raise Held("the path of the source goes through a link")
    full = os.path.join(tree, *parts)
    if os.path.lexists(full) and not os.path.isdir(full):
        raise Held("the path of the source is a file")
    names = os.listdir(full) if os.path.isdir(full) else []
    if any(ARGOCD_SOURCE.fullmatch(name) for name in names):
        raise Held("the folder holds an .argocd-source file, which changes the source in the cluster")
    if any(name in KUSTOMIZATIONS for name in names):
        raise Held("the folder is a Kustomize folder, and no option of Kustomize keeps its type and changes nothing")
    charts = [name for name in names if name.endswith("Chart.yaml")]
    if charts:
        name = app["metadata"]["name"]
        if charts != ["Chart.yaml"] or "directory" in source or app.get("kind") != "Application" or \
                not SOURCE_NAME.fullmatch(name):
            raise Held("the folder holds a chart whose release name is not surely the Application's own name")
        source["helm"] = {"releaseName": name}
        return "path", ["helm:", f"  releaseName: '{name}'"]
    if "directory" not in source:
        source["directory"] = {"include": "*"}
        return "path", ["directory:", "  include: '*'"]
    directory = source["directory"]
    if isinstance(directory, dict) and set(directory) == {"recurse"} and directory["recurse"] is False:
        directory["include"] = "*"
        return "recurse", ["include: '*'"]
    raise Held("the directory field of the source has a form that the door does not extend")


def typed_text(runner, text, docs, key, lines):
    """The text with these lines after the one line of the field `key`, at its indent, that makes its documents read
    as docs: the parser says which place is the right one. Held when no place is."""
    rows, tried = text.split("\n"), []
    for n, row in enumerate(rows):
        at = re.match(r"( *(?:- +)*)" + key + r":(?=[ \t]|$)", row)
        if at:
            pad = " " * len(at.group(1))
            tried.append("\n".join(rows[:n + 1] + [pad + line for line in lines] + rows[n + 1:]))
    if len(tried) > EDITS_MOST:
        raise Held(f"the file has more than {EDITS_MOST} places where the field can stand")
    split = [split_docs(one) for one in tried]
    read_yaml(runner, [doc for one in split for doc in one])        # one run of helm for all the places
    for one, parts in zip(tried, split):
        if same(read_yaml(runner, parts), docs):
            return one
    raise Held(f"the file does not write the field {key} of the source on a line of its own")


def typed_sources(runner, tree, links, found, name, header, texts):
    """Give each source of the Applications and ApplicationSets of this name its type, in the text of their files:
    texts, {path: text}, takes each file that changes. Held, or Failed, when one of them cannot have it, and the
    caller then drops every change of this name."""
    if sum(isinstance(app.get("metadata"), dict) and app["metadata"].get("name") == name for app, _rel in found) > 1:
        raise Held("the repository holds more than one object of this name, and an apply brings one to the cluster")
    changed = False
    for app, rel in found:
        if not isinstance(app.get("metadata"), dict) or app["metadata"].get("name") != name:
            continue
        why = []
        plain_files([([(app, rel)], None)], links, [], why=why)
        if not why:
            continue
        other = next((one["rule"] for one in why if one["rule"] != NO_TYPE), None)
        if other:
            raise Held(other)
        if not rel.lower().endswith((".yaml", ".yml")):
            raise Held("the file is no YAML file")
        text = texts.get(rel)
        if text is None:
            data = read(tree, rel)
            text = None if data is None else data.decode("utf-8")
        if text is None or "\r" in text:
            raise Held("the file is too big, or its lines end in another way than a plain line end")
        docs = read_yaml(runner, split_docs(text))
        at = [n for n, doc in enumerate(docs) if doc is not None and same(doc, app)]
        if None in docs or len(at) != 1:
            raise Held("the parser does not read each document of the file, or the file holds the object in a list "
                       "or twice")
        for i in sorted({one["i"] for one in why}):
            docs = copy.deepcopy(docs)
            key, lines = source_type(tree, docs[at[0]], sources(docs[at[0]])[i][2], header["repo"],
                                     header["revisions"])
            text = typed_text(runner, text, docs, key, lines)
        left = []
        plain_files([([(docs[at[0]], rel)], None)], links, [], why=left)
        if left:
            raise Held(left[0]["rule"])
        texts[rel] = text
        changed = True
    if not changed:
        raise Held("each source already names its type")


# The keys of a kustomization that change no source of an Application that it takes. Every other key counts as one that
# can: patches, replacements, vars, labels (whose fields name any place), and each key that the box does not know.
KUSTOMIZE_LEAVES = {"apiVersion", "kind", "metadata", "resources", "bases", "components", "namespace", "namePrefix",
                    "nameSuffix", "commonLabels", "commonAnnotations", "images", "replicas", "configMapGenerator",
                    "secretGenerator", "generatorOptions", "sortOptions", "buildMetadata"}
KUSTOMIZE_NAMES = {"namespace", "namePrefix", "nameSuffix"}     # those of them that change its namespace or its name
KUSTOMIZE_BASES = ("resources", "bases", "components")          # those that take the objects of a file or a folder
# A text that a tool can take as an address (Kustomize's repospec.go, v5.7.1: git::, a scheme, a user or a host before
# a colon, and GitHub's own name with none of them), also where a folder of the tree has that name
ADDRESS = re.compile(r"(?i)[^/]*[@:]|github\.com/|.*://", re.S)
APP_NAME = re.compile(r"[A-Za-z0-9._-]{1,253}")                 # a name or a namespace that the rename card can say


def changes_application(kustomize, folder, files, patched=False, leaves=KUSTOMIZE_LEAVES):
    """True when a build of this Kustomize folder takes one of these files, which hold Applications, and can change what
    it takes: by a key of a kustomization that it reads and that is not in leaves, by a component from outside the
    repository, or by the options of the source that names the folder (patched). The object in the file is then not the
    one that a cluster gets."""
    real = kustomize.real
    folder = None if folder is None else real(folder)
    if folder not in kustomize.files:
        return False
    folders, taken = kustomize.reach(folder)
    for at in () if patched else folders:
        doc = kustomize.docs.get(at)
        parts = doc.get("components") or [] if isinstance(doc, dict) else []
        if isinstance(doc, dict) and set(doc) - leaves or not isinstance(parts, list) or \
                any(inside(at, part) not in kustomize.files for part in parts):
            patched = True
    # reach follows no link to a folder, so such a folder counts as one with an Application
    return patched and (any(real(at) in files for at in taken) or any(real(at) != at for at in folders))


def unread_kustomization(kustomize):
    "any_file_rule's kind of answer for the first kustomization that the box does not read (READ_MAX too), or None."
    for folder, path in sorted(kustomize.files.items()):
        if folder in kustomize.unread or not isinstance(kustomize.docs.get(folder), dict):
            return "the repository has a kustomization that the door cannot read", path
    return None


def bases_hidden(kustomize):
    """The keys of KUSTOMIZE_BASES with a base that the tree does not show as a file of it or one of its Kustomize
    folders: an address, a file that is not there, a path that the box does not follow. Git does not say then which
    objects the kustomization takes, and for a component also not which names it writes. Kustomize reads its keys in any
    case, so they count so here."""
    hidden = set()
    for folder, doc in kustomize.docs.items():
        for key, items in doc.items():
            if str(key).casefold() not in KUSTOMIZE_BASES or items is None:
                continue
            for item in items if isinstance(items, list) else [None]:
                path = inside(folder, item)
                if path is None or ADDRESS.match(item) or \
                        path not in kustomize.files and not is_file(kustomize.tree, path):
                    hidden.add(str(key).casefold())
    return hidden


def retired(own, apps, ends, path, wanted, held, kustomize):
    """[(name, same, like)] for each Application and ApplicationSet that the file at `path` holds at HEAD: its namespace
    and name (APP_NAME), the other files that hold it too, and the other files that hold its name where git does not
    say whether it is the same object. For a commit that gives the file a name which Argo CD reads as no manifest
    (door_targets.sources_retire). Held where it holds none, and where anything of the repository can read it at its
    path: the commit would take it from that reader. The box follows git alone, and what the cluster runs is the owner's
    to know. own: the objects of the file, whose card asks that the cluster has none of them, so what they would read
    holds nothing; apps: those of each other file; ends: where each link of HEAD ends (unpack); wanted: the charts and
    Kustomize folders that read the file; held: (the reason of any_file_rule or unread_kustomization, its file where the
    door may name it, or None); kustomize: the Kustomize folders of HEAD."""
    if held:
        raise Held(f"{held[1]}: {held[0]}" if held[1] else held[0])
    if wanted:
        raise Held("a chart or a Kustomize folder of the repository reads it")
    if any(end in (".", path) or path.startswith(end + "/") for end in ends):
        raise Held("a link of the repository leads to it")
    files = {rel for _app, rel in apps[0][0]}
    changed = "changes an Application, so the door cannot tell what that one reads"
    if any(changes_application(kustomize, folder, files) for folder in kustomize.files):
        raise Held(f"a kustomization of the repository {changed}")
    # True when Kustomize gives an Application of another file a namespace or a name that the file does not write, or
    # can give one to an Application of a base that the tree does not show. A source's own options count for any folder:
    # it can be of another repository or revision, or not in the tree
    leaves, hidden = KUSTOMIZE_LEAVES - KUSTOMIZE_NAMES, bases_hidden(kustomize)
    plain = {key.casefold() for key in leaves}
    moved = any(changes_application(kustomize, folder, files, leaves=leaves) for folder in kustomize.files) or \
        "components" in hidden or \
        hidden and any(str(key).casefold() not in plain for doc in kustomize.docs.values() for key in doc)

    def called(app):
        meta = app.get("metadata") if isinstance(app.get("metadata"), dict) else {}
        return app.get("kind"), meta.get("namespace") or None, meta.get("name")
    for app, _rel in apps[0][0]:
        name = said_text(called(app)[2])
        # what plain_files reads as a source of any folder; a templatePatch is any_file_rule's
        spec = app.get("spec") if isinstance(app.get("spec"), dict) else {}
        loose = False
        if app.get("kind") == "ApplicationSet":
            template = spec.get("template") if isinstance(spec.get("template"), dict) else {}
            loose = generator_template(spec.get("generators"))
            spec = template.get("spec") if isinstance(template.get("spec"), dict) else {}
        if loose or "sourceHydrator" in spec:
            raise Held(f"{name} can read any folder: {LOOSE}")
        for i, (_name, _namespace, source, every, _patched) in enumerate(sources(app)):
            # a template counts in the path as it is written: inside() takes its part away with a .. after it
            raw, chart, ref = source.get("path"), source.get("chart"), source.get("ref")
            folder = None if isinstance(raw, str) and "{{" in raw else inside("", raw)
            remote = isinstance(chart, str) and chart and "{{" not in chart         # a chart of a helm repository
            options = source.get("kustomize")
            if isinstance(options, dict) and options.get("patches") and \
                    changes_application(kustomize, folder, files, patched=True):
                raise Held(f"{name} {changed}")
            moved = moved or isinstance(options, dict) and bool((KUSTOMIZE_NAMES | {"patches"}) & set(options))
            for value in named_values(source):
                if not isinstance(value, str):
                    raise Held(f"{name} takes values from a file that only a cluster knows")
                if remote and not value.startswith("$") and "{{" not in value:
                    continue            # a file of that chart's own archive
                mark, _, rest = value[1:].partition("/")
                base = ""
                if not value.startswith("$") or not any(one.get("ref") == mark for one in every):
                    base, rest = folder or "", value
                if "$" in rest:                     # a variable of the build, such as $ARGOCD_APP_NAME
                    raise Held(f"{name} takes values from a file that only a cluster knows")
                # a pattern or a template counts as each file below the folder before its first such character
                plain = re.split(r"[*?\[{\\]", rest, maxsplit=1)
                at = inside(base, posixpath.dirname(plain[0]) if len(plain) > 1 else rest)
                if at is None and not re.match(r"(?i)https?://", value):
                    raise Held(f"{name} takes values from a file that only a cluster knows")
                if at == path or len(plain) > 1 and (".." in plain[1] or at is not None and
                                                     (at == "" or path.startswith(at + "/"))):
                    raise Held(f"{name} takes it as its values")
                if "{{" in value:
                    raise Held(f"{name} takes values from a file that only a cluster knows")
            # the two sources of no folder, as plain_files knows them: a chart of a helm repository, and a reference
            # alone among several sources
            if remote:
                continue
            single = i == 0 and isinstance(spec.get("source"), dict)
            if not single and "path" not in source and "chart" not in source and isinstance(ref, str) and ref and \
                    "{{" not in ref and not any(key in source for key in SOURCE_TOOLS):
                continue
            if folder is None:
                raise Held(f"the source of {name} is a folder that only a cluster knows")
            if folder in ("", path) or path.startswith(folder + "/"):
                raise Held(f"the source of {name} is the folder that holds it")
    if not own:
        raise Held("it holds no Application, so it stops no key record by one")
    others, names = [(called(app), rel) for app, rel in apps[0][0]], []
    for app, _rel in own:
        kind, space, name = called(app)
        if not all(isinstance(one, str) and APP_NAME.fullmatch(one) for one in (name, space or "none")):
            raise Held("it holds an Application whose name or namespace is no plain word, so no card can name it")
        notes = ", ".join(["ApplicationSet"] * (kind == "ApplicationSet") + ["no namespace"] * (space is None))
        alike = [(other, rel) for (one, other, called_so), rel in others if (one, called_so) == (kind, name)]
        names.append(((f"{space}/" if space else "") + name + (f" ({notes})" if notes else ""),
                      [rel for other, rel in alike if space and other == space and not moved],
                      [rel for other, rel in alike if moved or None in (space, other)]))
    return names


def source_report(runner, tree, links, header, exposure, held):
    """The report of one read of the sources at HEAD: {applications, stops, any_file_rule, fixed, unfixed, missing}.
    applications: each Application and ApplicationSet with its file, kind, name, the form of each source
    (source_view) and the rule of plain_files that the source, or the object, breaks. stops: each other file that
    stops every key record, as {path, size, rule}, with no path and no size for one that the door gives no agent
    (door_targets.source_path_refused), and no size for a link to such a one. any_file_rule: the first reason of
    any_file, or None. fixed: {path: the bytes of the file with each source of the names of header.fix typed};
    unfixed: [{name, rule}] and missing: the names that no file has. held: any_file_rule's answer."""
    import door_targets
    repo, revisions = header.get("repo"), header.get("revisions")
    names = header.get("fix") or []
    if not isinstance(repo, str) or not isinstance(revisions, list) or not isinstance(names, list) or \
            not all(isinstance(one, str) for one in revisions + names):
        raise Failed("a read of the sources names its repository, its revisions and its Applications")
    skipped = []
    found, _none = applications(runner, application_texts(tree, skipped), skipped)

    def shown(path):
        return None if path is None or door_targets.source_path_refused(path, {"exposure": exposure}) else path
    why = []
    plain_files([(found, None)], links, [], why=why)
    listed = []
    for app, rel in found:
        meta = app.get("metadata") if isinstance(app.get("metadata"), dict) else {}
        rules = {one["i"]: one["rule"] for one in reversed(why) if one["app"] is app}
        views = []
        for i, (_name, _namespace, source, _every, _patched) in enumerate(sources(app)):
            view = source_view(source, repo, revisions)
            if i in rules:
                view["rule"] = rules[i]
            views.append(view)
        listed.append(dict({"file": shown(rel), "kind": app["kind"], "name": said_text(meta.get("name")),
                            "sources": views}, **({"rule": rules[None]} if None in rules else {})))
    stops = [(rel, UNREAD) for rel in dict.fromkeys(skipped)]
    try:
        head_secrets(runner, tree, stops)
    except (Failed, Late, OSError):
        stops.append((None, "the box could not read every YAML and JSON file of the repository in its time"))
    named, top = {}, os.path.realpath(tree)
    for rel, rule in stops:
        path, size = shown(rel), None
        if path is not None:        # of a link, the size is that of its end: given only where the end has a name too
            real = os.path.realpath(os.path.join(tree, *rel.split("/")))
            if real.startswith(top + os.sep) and shown(os.path.relpath(real, top).replace(os.sep, "/")):
                size = os.path.getsize(real)
        named.setdefault(rel, {"path": path, "size": size, "rule": rule})
    texts, unfixed, missing = {}, [], []
    known = {app["metadata"].get("name") for app, _rel in found
             if isinstance(app.get("metadata"), dict) and isinstance(app["metadata"].get("name"), str)}
    for name in names:
        if name not in known:
            missing.append(name)
            continue
        tried = dict(texts)
        try:
            if skipped:
                raise Held(f"another file of the repository stops it: {UNREAD}")
            typed_sources(runner, tree, links, found, name, header, tried)
        except (Held, Failed) as e:
            unfixed.append({"name": name, "rule": str(e)})
            continue
        texts = tried
    report = {"v": 1, "ok": True, "applications": listed, "stops": list(named.values())[:STOPS_MOST],
              "stops_left": max(0, len(named) - STOPS_MOST),
              "any_file_rule": None if held is None else {"rule": held[0], "path": shown(held[1])},
              "fixed": {rel: base64.b64encode(text.encode()).decode() for rel, text in texts.items()},
              "unfixed": unfixed, "missing": missing}
    if len(json.dumps(report)) > ANSWER_MAX:
        raise Failed("the sources of the repository are more than the door reads at a time")
    return report


# The words of a Kustomize folder that the door judges by its build and by its text (door_targets.gitops_files)
STOPPED = "could not be rendered at HEAD, as an Application stopped it"
# The words of a Kustomize folder that a commit is refused for, where the door could not build it at HEAD either: they
# stand in place of door_targets.render_broken's own, before the reason
FRESH = "is new in this commit, and the door cannot build it"
NOT_HERE = "; it can take something that is not in the repository"
NOT_ALONE = "was a Component that Kustomize could not build by itself at HEAD, and the door cannot read its build " \
            "after this commit"
FROM_ELSEWHERE = "can take something that is not in the repository and that it does not take at HEAD, and the door " \
                 "cannot build it"


def answer(header, tar, blobs, tools, scratch, log=False):
    """The report of one commit: {ok, files: {path: {head, units, built, before, after, plain}},
    units: {id: unit_report}}.
    head_secrets: the ExternalSecrets of the whole tree at HEAD (head_secrets), read only for a commit with the word
    ExternalSecret in a file that a plain source applies (door_targets.store_key_place) or that is not built
    (door_targets.card_key_place), and None for every other commit and for a tree that the box could not read.
    files: the bytes at HEAD of each path of the commit (base64, or None), the units that read it, whether any chart
    or Kustomize folder at all reads it (built: a Component or a folder reached by a link too, also where units names
    none of them), its documents at
    HEAD and after the commit as the parser reads them (read_file), and whether a plain directory source applies it
    as it is (plain_files). Or {ok: False, skip} when no render can
    be made of this repository here, whatever the commit, and {ok: False, why} when the render of this commit
    failed: the first keeps the rules that need no render, and the second refuses the commit.
    The op sources asks for no commit: its report is source_report's. The op retire is the commit that gives one file
    a new name (its delete, then the new file): its report is a commit's, with the names of the file's Applications
    (retired), or {ok, held: why the file keeps its name}. It renders no unit, because a unit that reads the file is
    such a why."""
    if tools is None:
        return {"v": 1, "ok": False, "skip": "the pinned helm and kustomize are not on the door yet"}
    if len(tar) > TAR_MAX:
        return {"v": 1, "ok": False, "skip": f"the repository's tarball is over {TAR_MAX // 2 ** 20} MiB"}
    runner = Runner(tools, scratch, log=log)
    runner.quiet = header.get("op") == "retire"     # a program that fails on such a file can say a word of it
    exposure = [p for p in header.get("exposure") or [] if isinstance(p, str)] \
        if isinstance(header.get("exposure"), list) else []
    before, after = os.path.join(scratch, "before"), os.path.join(scratch, "after")
    os.makedirs(before)
    try:
        ends = [] if header.get("op") == "retire" else None
        links = unpack(tar, before, ends)
        copy_tree(before, after)
        commit = []
        for entry, data in zip(header.get("files") or [], blobs):
            path = entry.get("path")
            if safe(path) is None:
                raise Failed("a path of the commit is no path of a repository")
            put(after, path, data, entry.get("mode"))
            commit.append(path)
        # A file of the commit in the place of a link, or of a folder that a link named, can turn another link of
        # HEAD to a place outside the tree.
        if stray_links(after):
            raise Failed("after this commit a link of the repository ends outside it")
        trees = (before, after)
        heads = {}
        for path in commit:
            heads[path] = read(before, path, most=HEAD_MAX)
            if heads[path] is None and os.path.lexists(os.path.join(before, *path.split("/"))):
                # the commit's own choice of path, so a refusal and no reason to render nothing
                raise Failed(f"{path} at HEAD is a link, a folder or more than {HEAD_MAX // 2 ** 20} MiB")
        yaml_names = [path for path in commit if path.lower().endswith((".yaml", ".yml"))]
        kustomize = [Kustomize(runner, tree) for tree in trees]
        app_texts = [application_texts(tree) for tree in trees]
        # one run of helm reads every text that needs no render: the commit's files, the kustomizations and the
        # Applications of both trees. The readers below find them read.
        read_yaml(runner, [text for path in yaml_names for data in (heads[path], read(after, path))
                           for text in file_docs(data) or []]
                  + [text for k in kustomize for text in k.texts] + [text for found in app_texts for text in found[0]]
                  + owner_docs(before))
        files = {}
        for path in commit:
            files[path] = {"head": None if heads[path] is None else base64.b64encode(heads[path]).decode(),
                           "units": [], "built": False,
                           "before": read_file(runner, heads[path]) if path in yaml_names else None,
                           "after": read_file(runner, read(after, path)) if path in yaml_names else None}
        apps = [applications(runner, found_texts) for found_texts in app_texts]
        for k in kustomize:         # by both trees: what an Application of HEAD applied can still be in the cluster
            for found, _unread in apps:
                k.name(found)
        for path, mark in plain_files(apps, links, commit).items():
            files[path]["plain"] = mark
        own = []
        if header.get("op") == "retire":    # what the old file holds is what no cluster has: it reads nothing
            (found, unread), after_it = apps
            own = [one for one in found if one[1] == commit[0]]
            apps = [([one for one in found if one[1] != commit[0]], unread), after_it]

        def inputs(n, kind, root):
            """(the value sets that tree n gives a unit, None), or (None, why the door cannot give the unit what a
            cluster gives it in that tree)."""
            found, unread = apps[n]
            if unread:
                return None, f"{unread} holds an Application that the parser cannot read"
            if kind == "kustomize" and root in kustomize[n].files and kustomize[n].docs.get(root) is None:
                return None, "its kustomization is not read"
            try:
                return value_sets(found, kind, root, exposure), None
            except Unknown as e:
                return None, f"an Application gives it {e}"
        # The Kustomize folders that the door builds, in each tree: each one by itself, and so each Component also where
        # others take it, as what takes it can change what it makes, and git does not name all that a cluster builds.
        # A Component that no Application names and of which the commit leaves no file is none: nothing of it is left
        # for a cluster to build or to apply.
        alone = [[r for r in k.files if not (
            k.component(r) and r not in k.named and next(tree_files(after, r), None) is None)] for k in kustomize]
        wanted = {}                     # (kind, root) -> the paths of the commit that it reads
        # The units that a file of the commit names, which decide the rules of its text: without the Components, and
        # without what a folder reads from the end of a link alone. What the door makes of those can refuse a commit,
        # and it takes no rule from their files: a patch that changes nothing there can change a pod of another folder.
        listed = {}

        def want(k, root, path, at=None):
            wanted.setdefault(("kustomize", root), set()).add(path)
            if not k.component(root) and (at is None or k.reads(root, at, ends=False)):
                listed.setdefault(("kustomize", root), set()).add(path)
        for path in commit:
            for at in [path] + also_at(links, path):
                for root in chart_roots(trees, at):
                    wanted.setdefault(("helm", root), set()).add(path)
                for k, roots in zip(kustomize, alone):
                    for root in roots:
                        if k.reads(root, at):
                            want(k, root, path, at)
        charts = sorted({posixpath.dirname(p) for tree in trees for p in find(tree, "Chart.yaml")})
        # a file of the commit that holds an Application: the units that the Application names, at HEAD or after the
        # commit, get their values from it. A path that only a cluster fills in asks for no build of the Components
        # that others take: the commit changes nothing of them.
        for found, _unread in apps:
            for app, file in found:
                if file in commit:
                    for _name, _namespace, source, _every, _patched in sources(app):
                        for root in charts:
                            if names_root(source, root):
                                wanted.setdefault(("helm", root), set()).add(file)
                        for k, roots in zip(kustomize, alone):
                            for root in roots:
                                if not k.shared(root) and names_root(source, root):
                                    want(k, root, file)
        # a chart elsewhere that takes a file of the commit as its values, by an Application's word
        for root in charts:
            named = set()
            for n in (0, 1):
                for one in (inputs(n, "helm", root)[0] or {}).values():
                    named |= set_paths(one)
            for path in commit:
                if named & set([path] + also_at(links, path)):
                    wanted.setdefault(("helm", root), set()).add(path)
        # a chart whose value sets the box cannot give can take files that no unit names (any_file)
        lost = any(inputs(n, "helm", root)[1] for n in (0, 1) for root in charts)
        if header.get("op") == "sources":       # a read of the tree at HEAD, with no commit
            return source_report(runner, before, links, header, exposure,
                                 any_file_rule(trees, apps, links, lost, kustomize))
        if header.get("op") == "retire":
            import door_targets
            held = any_file_rule(trees, apps, links, lost, kustomize) or unread_kustomization(kustomize[0])
            if held and held[1] and (door_targets.source_path_refused(held[1], {"exposure": exposure}) or
                                     not SOURCE_TEXT.fullmatch(held[1])):
                held = (held[0], None)
            try:
                names = retired(own, apps, ends, commit[0], wanted, held, kustomize[0])
            except Held as e:
                return {"v": 1, "ok": True, "held": str(e)}
        # without the Components: a build of one by itself refuses no commit by the count, which nobody could make smaller
        if len([1 for kind, root in wanted if kind == "helm" or not all(
                k.component(root) for k in kustomize if root in k.files)]) > UNITS_MOST:
            raise Failed(f"the commit touches more than {UNITS_MOST} charts and Kustomize folders: commit fewer at "
                         f"a time")
        for paths in wanted.values():
            for path in paths:
                files[path]["built"] = True
        units = {}
        for kind, root in sorted(wanted):
            runner.on_time()
            uid = f"{kind}:{root or '.'}"
            on = wanted[kind, root] if kind == "helm" else listed.get((kind, root), ())
            for path in on:
                files[path]["units"].append(uid)
            base = {"kind": kind, "root": root or ".", "ok": False, "broke": False, "changed": []}
            (head_sets, head_why), (new_sets, new_why) = inputs(0, kind, root), inputs(1, kind, root)
            # A folder with no kustomization at HEAD is no folder that the door could never build: a cluster applied
            # its files as they are, or nothing of it, and what Kustomize makes of it is all the commit's. But an
            # Application that stops the build at HEAD, and does so after the commit, is not the commit's doing.
            fresh = kind == "kustomize" and root not in kustomize[0].files and (not head_why or head_why != new_why)
            stopped = fresh and head_why
            if fresh:
                head_sets, head_why = {}, None
            if head_why:                # as the repository's own people left it: the rules that need no render
                units[uid] = dict(base, why=head_why)
            elif new_why:               # the commit's doing: refused, so that no commit takes a unit out of the render
                units[uid] = dict(base, broke=True, why=f"after this commit, {new_why}")
            else:
                # An Application of HEAD that the tree no longer holds can still be in the cluster: its values stay.
                pairs, seen = [], set()
                for key in list(head_sets) + [k for k in new_sets if k not in head_sets]:
                    pair = (head_sets.get(key), new_sets.get(key) or head_sets[key])
                    same = json.dumps(pair, sort_keys=True)
                    if same not in seen:
                        seen.add(same)
                        pairs.append(pair)
                shut = closed(runner, trees, kind, root, kustomize, pairs, exposure)
                units[uid] = unit_report(runner, trees, kind, root, pairs, shut=shut)
                if shut and on:         # the words stay few; what a link's end alone reads takes no rule from a file
                    units[uid]["closed"] = closed(runner, trees, kind, root, kustomize, pairs, exposure, ends=False)
                # The Applications whose values after the commit the unit rendered: door_targets decides the helm
                # values of those alone by the render (rendered_by), and holds every other one's where they name a
                # Secret (an Application in a file that the box does not read, or that a chart renders).
                units[uid]["apps"] = [one["app"] for one in new_sets.values() if one.get("app")]
                if stopped and on:      # the commit ends what stopped the build: its files keep the text's rules too
                    units[uid].update(closed=True, shut=STOPPED)
            # What the door cannot build after the commit, and could not at HEAD, keeps the rules that need no render
            # (unit_report), and those read no file from elsewhere. So a commit brings no new name of one there. The
            # words give no name: the kustomization can be one that the door gives no agent.
            failed, built, at_head = units[uid].pop("failed", ("", False, None))
            unbuilt = failed.startswith("kustomize failed") and not built       # Kustomize itself ends the build
            if kind == "kustomize" and kustomize[0].component(root) and not units[uid]["ok"] and not (
                    unbuilt and kustomize[1].component(root)) and (at_head or "").startswith("kustomize failed"):
                # The folders that took it were judged in its place, as Kustomize could not build it alone. That ends
                # here, and nobody judged what it makes alone, or what its files are: it is as good as new.
                units[uid].update(broke=True, said=NOT_ALONE, why=failed)
            if kind == "kustomize" and root in kustomize[1].files and not units[uid]["ok"]:
                now = kustomize[1].outside(root)
                more = now - kustomize[0].outside(root, there=True)
                if not on and not now and kustomize[1].shared(root) and unbuilt:
                    # A Component that Kustomize cannot build alone, with all that it reads in the tree, and that no
                    # Application names: no cluster builds it alone either, and the folders that take it judge it. One
                    # that was another folder at HEAD is on a file of the commit, and stays.
                    del units[uid]
                elif fresh:
                    units[uid].update(broke=True, said=FRESH, why=units[uid]["why"] + (NOT_HERE if more else ""))
                elif more and not units[uid]["broke"]:
                    units[uid].update(broke=True, said=FROM_ELSEWHERE)
        tags = yaml_tags(runner, after, [p for p in commit if read(after, p) is not None])
        held = sorted(p for p, v in (tags or {}).items() if v.get("tags"))
        stop = f"{held[0]} of the commit holds a YAML tag outside the core schema, so the box ran no generator" \
            if held else None
        report = {"v": 1, "ok": True, "files": files, "units": units, "tags": tags,
                  "generated": generated(runner, before, after, stop=stop), "owner": owned(runner, before),
                  "apps": None if apps[0][1] else app_roots(apps[0][0]),
                  "values": None if apps[0][1] else chart_values(apps[0][0], exposure),
                  "any_file": any_file(trees, apps, links, lost, kustomize), "head_secrets": None}
        if header.get("op") == "retire":
            report["retired"] = names
        # last, so that a tree that takes too long to read costs the commit only the key records' pass
        if any((files[path].get("plain") is True or not files[path]["built"]) and
               SECRET_WORD.encode() in (read(after, path) or b"").lower() for path in commit):
            try:
                report["head_secrets"] = head_secrets(runner, before)
            except (Failed, Late, OSError):
                pass
    except Skip as e:
        return {"v": 1, "ok": False, "skip": str(e)}
    except Late:
        return {"v": 1, "ok": False, "why": f"the render took longer than {TOTAL_SECONDS} seconds: commit fewer "
                                            f"charts at a time"}
    except Failed as e:
        return {"v": 1, "ok": False, "why": str(e)}
    if len(json.dumps(report)) > ANSWER_MAX:
        return {"v": 1, "ok": False, "why": "the commit changes more rendered objects than the door reads at a time: "
                                            "commit fewer charts at a time"}
    return report


def find(tree, name):
    "The paths of every file of that name in a tree."
    found = []
    for folder, dirs, names in os.walk(tree):
        dirs[:] = [d for d in dirs if d != ".git" and not os.path.islink(os.path.join(folder, d))]
        if name in names:
            found.append(os.path.relpath(os.path.join(folder, name), tree).replace(os.sep, "/"))
    return found


# ---------------------------------------------------------------- one request

def take(stream):
    "(header, the tarball, the bytes of each file of the commit or None for a delete) of one request."
    line = stream.readline(1024 * 1024 + 1)
    header = json.loads(line)
    if not isinstance(header, dict) or header.get("v") != 1:
        raise ValueError("no request of version 1")

    def exactly(size):
        data = stream.read(size)
        if len(data) != size:
            raise ValueError("the request ended early")
        return data
    if header.get("op") not in ("render", "sources", "retire"):
        return header, b"", []
    size = header.get("tar")
    if not isinstance(size, int) or not 0 <= size <= TAR_MAX + 1 or not isinstance(header.get("files"), list):
        raise ValueError("a render names its tarball and its files")
    tar, blobs = exactly(size), []
    for entry in header["files"]:
        size = entry.get("size") if isinstance(entry, dict) else None
        if size is not None and (not isinstance(size, int) or not 0 <= size <= TAR_MAX):
            raise ValueError("a file's size")
        blobs.append(None if size is None else exactly(size))
    return header, tar, blobs


def serve(stream, out, tools, check=True):
    """One request of the door's, answered. With check, which only a test turns off, the helper renders nothing where
    it can reach a network or a key of the door: the box is the unit's, and a helper that was started another way has
    none."""
    try:
        header, tar, blobs = take(stream)
        facts = probe()
        if header.get("op") == "probe":
            said = dict(facts, v=1, ok=True)
        elif check and not facts["boxed"]:
            said = {"v": 1, "ok": False, "skip": "the render helper is not in its box"}
        else:
            # the box's private /var/tmp is on the disk; /tmp can be memory
            base = "/var/tmp" if check and os.path.isdir("/var/tmp") else None
            scratch = tempfile.mkdtemp(prefix="door-render-", dir=base)
            try:
                said = answer(header, tar, blobs, tools, scratch, log=check)
            finally:
                shutil.rmtree(scratch, ignore_errors=True)
    except (ValueError, OSError, RecursionError) as e:
        said = {"v": 1, "ok": False, "why": f"the render helper could not read its request ({e.__class__.__name__})"}
    out.write(json.dumps(said).encode())
    out.flush()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["box"]:
        sys.exit("door_render.py box: one request on standard input (door.py sends it)")
    serve(sys.stdin.buffer, sys.stdout.buffer, installed_tools())


if __name__ == "__main__":
    main()
