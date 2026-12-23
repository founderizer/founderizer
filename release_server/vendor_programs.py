"""The vendor programs that the helper downloads: the pins of Node.js, gh and uv, and the code that checks a download.

fleet.py, the helper of every machine, installs Fleet's pinned gh in ~/.local/bin and Fleet's pinned uv and Node under
~/.fleet/programs/tools. Their versions, addresses and SHA-256s were in fleet.py, which .github/CODEOWNERS leaves out
as a whole file so that ordinary product changes stay unblocked, and a check by names in fleet.py could never be sure
to catch a change to them. They are here now, in release_server/, which CODEOWNERS gives to the owner, with the
functions that download a program and hold it to its pin (program_unpack, program_tool, ensure_gh): each reads its
version, address and SHA-256 here and takes none from its caller. fleet.py passes in only a kind ("node", "uv") and
its own services: the folder of its programs, the exception it raises (Refused), its name at an outside site, its
check of a program's start, its lock folder, the network (fetch) and its runs (run). release_server/vendor_pins.py
watches this file whole, and in fleet.py each statement that binds or changes `vendor_programs`.

The pins stay plain literals: scripts/release_sbom.py reads them as data (ast.literal_eval), with no import. At import
this module takes read-only copies of its maps (_GH_SYSTEMS, _GH_ARCH, _GH_BUILDS, _UV_BUILDS, _NODE_BUILDS), and its
functions read only those: a later `vendor_programs.NODE_BUILDS[...] = ...` or `.update(...)` changes nothing that is
checked. publish.py publishes this file beside fleet.py, which loads it by its own path (importlib, with no import of a
`release_server` package). Standard library only.

Known limit (Miguel's choice A on #327 and #341, 21 Dec 2026): this guards against an unreviewed edit of a pin, a
digest or this verifier, not against other code of the helper's own process. Python has no wall inside one process:
fleet.py, threads.py, or any module that the helper loads could rebind this module's attributes at runtime
(`vendor_programs._NODE_BUILDS = ...` through an alias). In a release, such code is a change to those files, which
ships only through a pull request with two blind reads, and the gate catches the direct forms. Code that Python loads
from the machine itself (a user site folder: the helper runs without -s) is outside what a release can guard. Closing
both fully would take a verifier in a separate process under its own OS user, which alone writes the program folders.
"""
import contextlib
import fcntl
import glob
import hashlib
import io
import os
import shutil
import stat
import subprocess
import tarfile
import types
import urllib.request
import zipfile

# The GitHub CLI of the task sessions (gh), as GitHub builds it. A session's GH_TOKEN is for gh and the GitHub tool, but
# on 10 November 2026 the fleet's Linux servers had no gh (task sessions answered "gh: command not found"), and the
# agents used curl in its place. The helper puts gh in ~/.local/bin of its own OS user, as it puts the door's ops there:
# that needs no root, no package source and no root file, which only a join run as root can put on a server, so gh
# reaches a running server with the release that carries this pin, and a new server with its first agent. On every
# machine, Linux or Mac, the pinned copy is first on the PATH, so every session runs the same gh (the owner, 11 November
# 2026: a Mac of the fleet uses it too, for consistency); a gh that the machine has elsewhere (a distribution's package,
# Homebrew's) stays as it is for its other uses. The pin is a version at least seven days old (the owner's rule for
# npm packages), and each file is held to its SHA-256: the archive to the one that GitHub publishes with the release
# (gh_<version>_checksums.txt, which the release's build attestation signs too), and its bin/gh to the one read out
# of that archive.
GH_VERSION = "2.103.3"          # GitHub's release of 26 October 2026
GH_RELEASES = "https://github.com/cli/cli/releases/download"
GH_SYSTEMS = {"Linux": "linux", "Darwin": "macOS"}
GH_ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
GH_BUILDS = {   # gh's name for a system: (its archive, the archive's SHA-256, the SHA-256 of the bin/gh in it)
    "linux_amd64": ("tar.gz", "4c806978ffce1cec70853302a56d70ac6da4f19bae7adca4e1a8ab00633dd91d",
                    "b768184570b12536be4ac1528893f6340d1c6a7b40b56ad45bca9cd0e87ad34d"),
    "linux_arm64": ("tar.gz", "ee32df2323c8847f5fac6cb6b4b69ca75828e9329a8f22f677021f7b3306ce63",
                    "a82a52e1bbe05bcd485f8cbbd5aa67e11a76fce6bdad394a2d179e1c24cfe367"),
    "macOS_amd64": ("zip", "a2f86418f4350ae6e9ec60d5000bdf7665728436946a97fc27fe50e6ae752682",
                    "547afd9491efe0730c7f42791b53529dccecda647837155cbd18ddedf92f799f"),
    "macOS_arm64": ("zip", "d700207eae9ae98fe2b89535c2c087c07823d4628c56364695a5a07ef311c062",
                    "5f8d7527e2bdf584249b030cdd1550c91d75e8afb40aa3c11573d416817a1260"),
}
GH_MOST = 64 << 20              # bytes of the archive, and of its program: they are about 15 and 40 MB
GH_ROOM = 3 * GH_MOST           # bytes free on the disk of ~/.local/bin before a try, so that a try fills no disk
GH_TRIES = 4                    # tries at one start of the helper, GH_WAIT seconds apart, while the network fails
GH_WAIT = 20

# The programs of the owner's MCP servers (fleet.py: ensure_package): Fleet's pinned Node for npm and Fleet's pinned uv
# for PyPI, each held to the SHA-256 of its vendor's build, in ~/.fleet/programs/tools.
UV_VERSION = "0.13.7"           # Astral's release of 3 November 2026
UV_RELEASES = "https://github.com/astral-sh/uv/releases/download"
UV_BUILDS = {   # gh_platform's name for a system: (the archive's target, its SHA-256, which the release's .sha256 says)
    "linux_amd64": ("x86_64-unknown-linux-gnu", "c5221ff41b7892bfc223543883600125f6a47fe845093e0f5bdff4f359196d83"),
    "linux_arm64": ("aarch64-unknown-linux-gnu", "71279f8d3c67241e807b9d8db872d1bf541579fb9f08b7d1eb1682196d1e57dc"),
    "macOS_amd64": ("x86_64-apple-darwin", "20c47e4c1f630b8abaff8c291fa9b9aa300fef92c4fbff95adf198b55287cda7"),
    "macOS_arm64": ("aarch64-apple-darwin", "81b811b57e4624df7ed3aac148e0359100d9962f3d9dce00aec533dc2e086731"),
}
# A new pin of Node is a new folder for each npm install (package_folder): the installs of the pin before stay as
# they were, for each session that still runs them.
NODE_VERSION = "26.15.1"        # the Node.js security release of 17 December 2026 (CVE-2026-143945)
NODE_DIST = "https://nodejs.org/dist"
NODE_BUILDS = {  # (the archive's target, its SHA-256 in the release's SHASUMS256.txt, signed by a release key)
    "linux_amd64": ("linux-x64", "1866b4e5a0116e006cdffd40c32980429760613406df18fa5e8900efd0a662cd"),
    "linux_arm64": ("linux-arm64", "445cbe20f8dd106dabd470c81bcb0f7758684dac81dc2b68dffcb8af6de927b5"),
    "macOS_amd64": ("darwin-x64", "e03baed9ebdf74d98987bff133984d3546458ace517fe6669c6e995ff0c61a32"),
    "macOS_arm64": ("darwin-arm64", "61736b6519adcc3142aba5a7cffe0763cd750f96b58a27ea4c95f109d9fe6515"),
}
PROGRAM_ARCHIVE_MOST = 160 << 20    # bytes of the archive of uv (about 17 MB) or of Node (about 55 MB)


def _frozen(pins):
    """A read-only copy of a map of pins, taken once: a new dict (so a later change of the literal's dict is not
    seen) behind a MappingProxyType (so the copy takes no item and no update), each list or tuple value a tuple."""
    return types.MappingProxyType({key: tuple(value) if isinstance(value, (list, tuple)) else value
                                   for key, value in pins.items()})


# What the functions below read: the maps above as they were at import.
_GH_SYSTEMS = _frozen(GH_SYSTEMS)
_GH_ARCH = _frozen(GH_ARCH)
_GH_BUILDS = _frozen(GH_BUILDS)
_UV_BUILDS = _frozen(UV_BUILDS)
_NODE_BUILDS = _frozen(NODE_BUILDS)


def file_sha256(path):
    """The SHA-256 of a regular file without following symlinks, or None when it cannot be read."""
    digest = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        f = os.fdopen(fd, "rb")
        fd = None
        with f:
            for block in iter(lambda: f.read(1 << 20), b""):
                digest.update(block)
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)
    return digest.hexdigest()


def gh_platform(run=subprocess.run):
    """gh's name for this system and processor (linux_amd64, macOS_arm64), or None where GitHub builds no gh. A Python
    that runs under Rosetta on an Apple silicon Mac takes the arm64 build, as claude_platform does."""
    system, machine = _GH_SYSTEMS.get(os.uname().sysname), _GH_ARCH.get(os.uname().machine)
    if system == "macOS" and machine == "amd64":
        try:
            if run(["sysctl", "-n", "sysctl.proc_translated"], capture_output=True, text=True,
                   timeout=10).stdout.strip() == "1":
                machine = "arm64"
        except (OSError, subprocess.SubprocessError):
            pass
    name = f"{system}_{machine}"
    return name if name in _GH_BUILDS else None


def tool_target(kind, run=subprocess.run):
    """The target of the pinned archive of uv ("uv") or Node ("node") for this system (Node's "linux-x64"), or None
    where the vendor builds nothing for it (fleet.py: node_program and the paths of an install)."""
    return ((_UV_BUILDS if kind == "uv" else _NODE_BUILDS).get(gh_platform(run)) or (None,))[0]


@contextlib.contextmanager
def gh_program(archive, kind, member, refused):
    """The program in gh's archive (a file object), as a file to read: the member at that path, and only a regular
    file. Nothing else of the archive is read or written."""
    try:
        opened = zipfile.ZipFile(archive) if kind == "zip" else tarfile.open(fileobj=archive, mode="r:gz")
    except (tarfile.TarError, zipfile.BadZipFile) as e:
        raise refused(f"the archive of gh {GH_VERSION} cannot be read ({type(e).__name__})") from None
    with opened:
        try:
            info = opened.getinfo(member) if kind == "zip" else opened.getmember(member)
        except KeyError:
            raise refused(f"the archive of gh {GH_VERSION} has no {member}") from None
        regular = (not info.is_dir() and not stat.S_ISLNK(info.external_attr >> 16) and info.file_size <= GH_MOST
                   if kind == "zip" else info.isfile() and info.size <= GH_MOST)
        if not regular:
            raise refused(f"{member} in the archive of gh {GH_VERSION} is not a program of at most {GH_MOST} bytes")
        with (opened.open(info) if kind == "zip" else opened.extractfile(info)) as f:
            yield f


def gh_copy(source, sink, digest, refused):
    """source into the file object sink, read in blocks into digest: at most GH_MOST bytes."""
    size = 0
    for block in iter(lambda: source.read(1 << 20), b""):
        size += len(block)
        if size > GH_MOST:
            raise refused(f"the files of gh {GH_VERSION} are larger than {GH_MOST} bytes")
        digest.update(block)
        sink.write(block)


def ensure_gh(home, gone, refused, agent, fetch=None, run=subprocess.run):
    """The pinned gh in ~/.local/bin of this OS user, which the helper's PATH and so every session's carries first.
    What it did: "there" (that gh is in place), "installed" (in place of no gh there, or of any other, older or newer),
    or "none" (GitHub builds no gh for this system). Where helpers still run as one OS user, they share its
    ~/.local/bin, so one of them installs it while the others wait, and then they find it in place. The archive stays
    in memory, and the program appears whole or not at all. Raises refused when the pinned files cannot be had here
    (the disk is nearly full, or the archive or its program is not the pinned one), and the error of the download
    when that fails. The helper's services: home, the folder of its lock file gh.lock; gone(pid), whether a process
    has ended; refused, its exception; agent, its name at an outside site; fetch: urlopen."""
    platform = gh_platform(run)
    if platform is None:
        return "none"
    kind, archive_sum, program_sum = _GH_BUILDS[platform]
    folder = os.path.join(os.path.expanduser("~"), ".local", "bin")
    target = os.path.join(folder, "gh")
    if file_sha256(target) == program_sum:
        return "there"
    os.makedirs(folder, exist_ok=True)
    os.makedirs(home, mode=0o700, exist_ok=True)
    with open(os.path.join(home, "gh.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)        # the lock ends with the file
        if file_sha256(target) == program_sum:
            return "there"                      # another helper of this user installed it a moment ago
        if shutil.disk_usage(folder).free < GH_ROOM:
            raise refused(f"the disk of {folder} has less than {GH_ROOM >> 20} MB free")
        for left in glob.glob(os.path.join(folder, ".gh.*.new")):
            pid = left.rsplit(".", 2)[-2]
            if pid.isdigit() and int(pid) != os.getpid() and gone(int(pid)):
                with contextlib.suppress(FileNotFoundError):
                    os.remove(left)             # what a helper that ended in the middle left behind
        name = f"gh_{GH_VERSION}_{platform}"
        new = os.path.join(folder, f".gh.{os.getpid()}.new")
        try:
            archive, got = io.BytesIO(), hashlib.sha256()
            with (fetch or urllib.request.urlopen)(urllib.request.Request(
                    f"{GH_RELEASES}/v{GH_VERSION}/{name}.{kind}", headers={"User-Agent": agent}),
                    timeout=60) as r:
                gh_copy(r, archive, got, refused)
            if got.hexdigest() != archive_sum:
                raise refused(f"the download of gh {GH_VERSION} does not match the SHA-256 that GitHub publishes")
            archive.seek(0)
            got = hashlib.sha256()
            with gh_program(archive, kind, f"{name}/bin/gh", refused) as program, \
                    open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755), "wb") as f:
                gh_copy(program, f, got, refused)
            if got.hexdigest() != program_sum:
                raise refused(f"the program in the archive of gh {GH_VERSION} is not the pinned one")
            os.chmod(new, 0o755)
            os.replace(new, target)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.remove(new)
    return "installed"


def _tool(kind, programs, refused, run):
    """The pin of uv ("uv") or Node ("node") for this system: its version, its archive's target and SHA-256, its folder
    under programs/tools and the archive's name. Refused where the vendor builds nothing for this system."""
    platform = gh_platform(run)
    builds, version = (_UV_BUILDS, UV_VERSION) if kind == "uv" else (_NODE_BUILDS, NODE_VERSION)
    if platform not in builds:
        raise refused(f"Founderizer installs no {kind} for {os.uname().sysname} {os.uname().machine}")
    target, digest = builds[platform]
    folder = os.path.join(programs, "tools", f"{kind}-{version}-{target}")
    name = f"uv-{target}" if kind == "uv" else f"node-v{version}-{target}"
    return version, digest, folder, name


def program_tool(kind, programs, starts, refused, agent, room, fetch=None, run=subprocess.run):
    """The folder of Fleet's pinned uv ("uv") or Node ("node") for this system, which the helper installs once for
    this OS user under programs/tools (program_unpack), and whose program starts on this machine (starts: fleet.py's
    program_starts). Refused where the vendor builds nothing for this system, and with the reason where its program
    does not start: the folder stays, so a try after the cause has gone downloads nothing."""
    version, _, folder, name = _tool(kind, programs, refused, run)
    if not os.path.exists(os.path.join(folder, "ready")):
        program_unpack(kind, programs, refused, agent, room, fetch, run)
    starts(f"{kind} {version}",
           os.path.join(folder, name, "uv") if kind == "uv" else os.path.join(folder, name, "bin", "node"), run,
           None if kind == "uv" else f"v{version}")
    return folder


def program_unpack(kind, programs, refused, agent, room, fetch=None, run=subprocess.run):
    """The archive of the pinned uv ("uv") or Node ("node") for this system (program_tool), downloaded and unpacked into
    its folder under programs/tools, which is in place once it has its file ready. One helper of this OS user at a time
    (programs/tools.lock). The archive is held to its pinned SHA-256 in memory and
    unpacked with tarfile's data filter, or with the same checks where this Python has none, so no member leaves the
    folder. Refused where the disk of programs has less than room bytes free."""
    version, digest, folder, name = _tool(kind, programs, refused, run)
    os.makedirs(os.path.dirname(folder), mode=0o700, exist_ok=True)
    with open(os.path.join(programs, "tools.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if os.path.exists(os.path.join(folder, "ready")):
            return                              # another helper of this user installed it a moment ago
        if shutil.disk_usage(programs).free < room:
            raise refused(f"the disk of {programs} has less than {room >> 20} MB free")
        url = f"{UV_RELEASES}/{version}/{name}.tar.gz" if kind == "uv" else f"{NODE_DIST}/v{version}/{name}.tar.gz"
        archive, got, size = io.BytesIO(), hashlib.sha256(), 0
        with (fetch or urllib.request.urlopen)(urllib.request.Request(url, headers={"User-Agent": agent}),
                                               timeout=120) as r:
            for block in iter(lambda: r.read(1 << 20), b""):
                size += len(block)
                if size > PROGRAM_ARCHIVE_MOST:
                    raise refused(f"the archive of {kind} {version} is larger than {PROGRAM_ARCHIVE_MOST >> 20} MB")
                got.update(block)
                archive.write(block)
        if got.hexdigest() != digest:
            raise refused(f"the download of {kind} {version} does not match its pinned SHA-256")
        shutil.rmtree(folder, ignore_errors=True)       # an earlier try that stopped before its mark
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:gz") as tar:
            for member in tar.getmembers():
                parts = member.name.split("/")
                if member.name.startswith("/") or ".." in parts or not (member.isfile() or member.isdir() or
                                                                         member.issym()):
                    raise refused(f"the archive of {kind} {version} holds {member.name!r}, which it may not")
            if hasattr(tarfile, "data_filter"):
                tar.extractall(folder, filter="data")
            else:                               # a Python from before the filter: the checks above, and no link out
                for member in tar.getmembers():
                    if member.issym() and (member.linkname.startswith("/") or ".." in os.path.normpath(
                            os.path.join(os.path.dirname(member.name), member.linkname)).split("/")):
                        raise refused(f"the archive of {kind} {version} links {member.name!r} out of its folder")
                tar.extractall(folder)
        with open(os.path.join(folder, "ready"), "w") as f:
            f.write(f"{kind} {version} {digest}\n")
