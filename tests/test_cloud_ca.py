"""The two CAs of a Founderizer Cloud hub as root makes, checks, repairs and gives them (hubsetup.py's cloud_ca and
cloud_worker_ca): at the first boot, and on a hub from before the worker CA through root's maintenance.

The fixtures here are test_cloud_bootstrap.py's too, which imports them. Nothing here reaches a server or the internet,
and nothing runs as root: each root step writes under a temporary folder that stands for `/`, each of its users is the
user that runs the test, and each command of the system goes to a stand-in (System). The keys, the CSRs and the
certificates are real (OpenSSL 3), and so is the gate's probe.

    python3 -m unittest -v test_cloud_ca
"""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import hubsetup
import vault
from leftovers import ROOT

KIT = Path(ROOT)
FLEET = "0123456789abcdef"
HOST = FLEET + ".hubs.example.com"
CIDR, HUB_IP, WORKER_IP = "10.77.0.0/24", "10.77.0.2", "10.77.0.3"
PUBLIC = "1.2.3.4"                                  # a global address that is no server's of ours
CALLBACK = "https://platform.example.com/api/cloud/bootstrap"
BEARER = hashlib.sha256(b"the owner's bearer key").hexdigest()
ME = (os.getuid(), os.getgid())                     # every OS user of the root steps, in a test
PROBE = f"runuser -u {hubsetup.CLOUD_GATE_USER} -- "


def find_openssl():
    try:
        return hubsetup.cloud_openssl()
    except hubsetup.Stop:
        return None


OPENSSL = find_openssl()


def ossl(*args, data=None):
    """What OpenSSL 3 prints for these arguments; the test fails with its words when it fails."""
    done = subprocess.run([OPENSSL, *map(str, args)], input=data, capture_output=True, timeout=60,
                          **({} if data is not None else {"stdin": subprocess.DEVNULL}))
    if done.returncode != 0:
        raise AssertionError(f"openssl {args[0]}: {done.stderr.decode('utf-8', 'replace')}")
    return done.stdout


def make_csr(folder, name, cn="owner-device", extra=()):
    """(the key's file, the CSR's PEM) of a new P-256 device key, as a device makes them."""
    key, csr = Path(folder, name + ".key"), Path(folder, name + ".csr")
    ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
    ossl("req", "-new", "-key", key, "-subj", f"/CN={cn}", *extra, "-out", csr)
    return key, csr.read_text()


def spki_sha256(pem, request=True):
    """The SHA-256 of the DER SubjectPublicKeyInfo of a CSR or a certificate, as OpenSSL gives it: the oracle of
    csr_sha256 that no line of hubsetup.py computes."""
    public = ossl("req" if request else "x509", "-pubkey", "-noout", data=pem.encode())
    return hashlib.sha256(ossl("pkey", "-pubin", "-outform", "DER", data=public)).hexdigest()


def text_of(pem):
    return ossl("x509", "-noout", "-text", data=pem.encode()).decode()


# the two lines of OpenSSL's configuration that make a certificate a CA as each one of the fleet is
CA_EXT = ("basicConstraints = critical,CA:TRUE,pathlen:0", "keyUsage = critical,keyCertSign,cRLSign")


def ca_cert(key, *ext, cn=hubsetup.CLOUD_WORKER_CA_NAME):
    """The PEM of a self-signed certificate of this key with this CN and these extension lines."""
    conf = Path(key).with_suffix(".cnf")
    conf.write_text("\n".join(("[req]", "prompt = no", "distinguished_name = dn", "x509_extensions = ext", "[dn]",
                               f"CN = {cn}", "[ext]", *ext, "")))
    return ossl("req", "-x509", "-new", "-key", key, "-sha256", "-days", "10", "-config", conf)


def with_public_half_of(key, other):
    """The PEM of a P-256 key's file whose private number is `other`'s and whose public half is `key`'s."""
    # SEC1's fixed form of a P-256 key: 7 bytes, the 32 of the private number, then the curve and the public point
    ours, theirs = (ossl("ec", "-in", one, "-outform", "DER") for one in (key, other))
    assert ours[:7] == bytes.fromhex("30770201010420")
    return (b"-----BEGIN EC PRIVATE KEY-----\n" + base64.encodebytes(theirs[:39] + ours[39:])
            + b"-----END EC PRIVATE KEY-----\n")


@contextlib.contextmanager
def other_users():
    """A system on which the steps can give a file to any user, as root can: each owner that fchown sets is kept by the
    file's inode, and lstat says it. Gives that record, inode -> (uid, gid)."""
    owners, lstat = {}, os.lstat

    def fchown(fd, uid, gid):
        owners[os.fstat(fd).st_ino] = (uid, gid)

    def said(path, **more):
        info = lstat(path, **more)
        return os.stat_result((*info[:4], *owners.get(info.st_ino, info[4:6]), *info[6:10]))
    with patch.object(hubsetup.os, "fchown", fchown), patch.object(hubsetup.os, "lstat", said):
        yield owners


def statement(csr_sha256, *, fleet=FLEET, at=None, **more):
    """The owner's create statement as the owner's app writes it: Python's sorted, compact JSON of its eight keys."""
    body = {"v": 1, "kind": "cloud-create", "fleet": fleet, "csr_sha256": csr_sha256, "owner_key_sha256": BEARER,
            "region": "fsn1", "size": "cx23", "at": int(time.time()) if at is None else at}
    body.update(more)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class Owner:
    """One new fleet as the owner's app makes it: a P-256 owner key, the first owner device's key and CSR, and the
    create statement signed with that owner key."""

    def __init__(self, folder, name="owner-device"):
        self.scalar = secrets.randbelow(vault.P256_N - 1) + 1
        self.key = vault.p256_public_b64(self.scalar)
        self.device_key, self.csr = make_csr(folder, name)
        self.spki = spki_sha256(self.csr)
        self.statement = statement(self.spki)
        self.signature = vault.p256_sign_der_b64(self.scalar, self.statement)
        self.token = secrets.token_urlsafe(32)

    def payload(self, **more):
        """first-boot.json in cloud_control's names, which C3's userdata.ts writes too."""
        data = {"v": 1, "fleet_id": FLEET, "hub_hostname": HOST, "private_cidr": CIDR, "hub_private_ip": HUB_IP,
                "create_statement": self.statement, "create_signature": self.signature, "owner_p256_pub": self.key,
                "first_owner_csr_pem": self.csr, "callback_url": CALLBACK, "callback_token": self.token}
        data.update(more)
        return data


class System:
    """The system's shell for the root steps: it records each script, answers the reads that they make, and runs only
    the gate's own user's commands for real (the gate's probe, the hub's GET /health), as the user that runs the test.
    `active`: what `systemctl is-active` of the gate says, one answer for each read (the last one stays), and
    `restarts` its NRestarts the same way (`is-enabled` of the gate says enabled); `hub`: the same for the hub's user
    service; `held`: (interface, address) of this server; `route`: the interface of the way to the hub; `ssh`: what
    `systemctl is-enabled` says of each unit of sshd and `passwd -S root` of root (its "root"). `hooks`: a part of a
    script -> a function that gets the script before its answer."""

    SSH_OFF = {"ssh.socket": "masked", "ssh.service": "masked", "sshd.service": "masked", "root": "L"}

    def __init__(self, active=("active",), hub=("inactive",), held=(("eth0", PUBLIC), ("enp7s0", HUB_IP)),
                 route="enp7s0", restarts=("0",), ssh=None):
        self.scripts, self.active, self.hub, self.held, self.route = [], list(active), list(hub), held, route
        self.restarts, self.ssh = list(restarts), dict(self.SSH_OFF if ssh is None else ssh)
        self.hooks = {}

    @staticmethod
    def take(answers):
        return answers.pop(0) if len(answers) > 1 else answers[0]

    def __call__(self, script, timeout=120):
        self.scripts.append(script)
        for part, hook in self.hooks.items():
            if part in script:
                hook(script)
        if script.startswith(PROBE):
            done = subprocess.run(script[len(PROBE):], shell=True, capture_output=True, text=True, timeout=60,
                                  stdin=subprocess.DEVNULL)
            return done.returncode, done.stdout, done.stderr
        if script == "ip -4 -o addr show":
            return 0, "1: lo    inet 127.0.0.1/8 scope host lo\n" + "".join(
                f"{n}: {name}    inet {ip}/32 brd {ip} scope global {name}\n"
                for n, (name, ip) in enumerate(self.held, 2)), ""
        if script == "ip -4 -o route get 1.1.1.1":
            return 0, f"1.1.1.1 via 172.31.1.1 dev eth0 src {PUBLIC} uid 0\n", ""
        if script.startswith("ip -4 -o route get "):
            return 0, f"{HUB_IP} via 10.77.0.1 dev {self.route} src {WORKER_IP} uid 0\n", ""
        if script.startswith("systemctl is-active ssh"):
            return 0, "inactive\ninactive\n", ""
        if "passwd -S root" in script:
            return 0, "".join(f"{name}={said}\n" for name, said in self.ssh.items()), ""
        if "systemctl show -p NRestarts" in script:
            return 0, f"active={self.take(self.active)}\nrestarts={self.take(self.restarts)}\nenabled=enabled\n", ""
        if script.startswith("systemctl is-active"):
            return 0, self.take(self.active) + "\n", ""
        if f"systemctl --user is-active {hubsetup.HUB_SERVICE}" in script:
            said = self.hub.pop(0) if len(self.hub) > 1 else self.hub[0]
            return (0 if said == "active" else 3), said + "\n", ""
        if "ufw " in script:
            return 0, "removed=0\n", ""
        return 0, "", ""

    def ran(self, part):
        return [script for script in self.scripts if part in script]

    # What hubsetup.cloud_gate_reading may run, word for word: three reads, which change nothing.
    READING = ("echo active=$(systemctl is-active founderizer-cloud-gate.service 2>/dev/null)\n"
               "echo restarts=$(systemctl show -p NRestarts --value founderizer-cloud-gate.service 2>/dev/null)\n"
               "echo enabled=$(systemctl is-enabled founderizer-cloud-gate.service 2>/dev/null)\n")

    def orders(self):
        """Each script but the reading of the gate's service: one with a word more or less than READING is an order."""
        return [script for script in self.scripts if script != self.READING]


class CloudCase(unittest.TestCase):
    """A temporary `/` for the root steps, with their lines kept in `said`."""

    def setUp(self):
        if OPENSSL is None:
            self.skipTest("this machine has no OpenSSL 3")
        self.tmp = Path(tempfile.mkdtemp(prefix="fz-cloud-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.root = str(self.tmp / "root")
        os.makedirs(self.root)
        self.said = []
        speaker = patch.object(hubsetup, "say", side_effect=self.said.append)
        speaker.start()
        self.addCleanup(speaker.stop)
        # root's own clone, as cloud_root_kit finds it: the program of the gate and the folder of the timers
        self.root_kit = self.tmp / "root-kit"
        (self.root_kit / ".git").mkdir(parents=True)
        shutil.copyfile(KIT / "cloud_gate.py", self.root_kit / "cloud_gate.py")
        self.central, self.vault = [], None

    def take_key(self, key, user, fleet):
        """central_install of the owner's key: its calls, and the vault's owner keys by its own rule (central_config:
        a key that the vault holds keeps the list, and any other key is the list alone)."""
        self.central.append((key, user, fleet))
        self.vault = hubsetup.central_config(ME[0], fleet, key, current=self.vault)

    def path(self, absolute):
        return Path(self.root + absolute)

    def write_payload(self, data):
        target = self.path(hubsetup.CLOUD_FIRST_BOOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(data))
        target.chmod(0o600)

    def first_boot(self, system=None, post=None, **more):
        """cloud_first_boot under the temporary root, with the system's stand-ins, a clock that follows network time,
        root's clone, and a hub that answers on its socket; the platform's post is `post`, or one 200 of a new
        fleet."""
        self.system = system or System()
        self.posts = []

        def platform(url, data):
            self.posts.append((url, json.loads(data)))
            return 200, {"ok": True, "fleet_id": FLEET, "state": "active"}, None
        given = dict(root=self.root, run=self.system, account=lambda name: ME, openssl=OPENSSL,
                     sleep=lambda seconds: None, synced=lambda: True, central=self.take_key, post=post or platform,
                     kit=str(self.root_kit), root_kit=str(self.root_kit), alone=lambda path: True,
                     python=sys.executable, health=lambda: True)
        given.update(more)
        return hubsetup.cloud_first_boot(**given)

    def hub_with_server(self):
        """A cloud hub's CA, the gate's copy of its certificate, a server certificate and hub.json, as a first boot
        leaves them: for the steps that run on a hub after it."""
        hubsetup.cloud_ca(self.root + hubsetup.CLOUD_CA, ME, OPENSSL)
        self.path(hubsetup.CLOUD_ETC).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.root + hubsetup.CLOUD_CA + "/hub-ca.crt", self.root + hubsetup.CLOUD_GATE_CA)
        hubsetup.issue_server_cert(self.root + hubsetup.CLOUD_CA, HOST, self.root + hubsetup.CLOUD_SERVER_CERT,
                                   self.root + hubsetup.CLOUD_SERVER_KEY, openssl=OPENSSL)
        self.path(hubsetup.CLOUD_HUB).write_text(hubsetup.cloud_hub_text(
            {"fleet_id": FLEET, "hub_hostname": HOST, "private_cidr": CIDR, "hub_private_ip": HUB_IP}, ME[0], PUBLIC))

    def mode(self, absolute):
        return stat.S_IMODE(os.lstat(self.root + absolute).st_mode)


class FleetCase(CloudCase):
    """A new fleet's first-boot file under the temporary root."""

    def setUp(self):
        super().setUp()
        self.owner = Owner(self.tmp)
        self.write_payload(self.owner.payload())


class Pair(CloudCase):
    """Each CA is made once, and what is there is checked before it is used."""

    def test_the_hub_ca_is_made_once_as_cloud_hub_makes_it(self):
        """Bug: a second run makes a new CA, which leaves each device's certificate without its CA; a folder with half
        a CA gets a new one; the CA can sign another CA; or its files are not the names and modes that cloud_hub.py's
        init_ca reads, so the hub makes a CA of its own at its first enroll."""
        ca = self.root + hubsetup.CLOUD_CA
        self.assertEqual(hubsetup.cloud_ca(ca, ME, OPENSSL), "made")
        key, crt = Path(ca, "hub-ca.key"), Path(ca, "hub-ca.crt")
        before = (key.read_bytes(), crt.read_bytes())
        self.assertEqual(hubsetup.cloud_ca(ca, ME, OPENSSL), "there")
        self.assertEqual((key.read_bytes(), crt.read_bytes()), before)
        self.assertEqual((self.mode(hubsetup.CLOUD_CA), self.mode(hubsetup.CLOUD_CA + "/hub-ca.key"),
                          self.mode(hubsetup.CLOUD_CA + "/hub-ca.crt")), (0o700, 0o600, 0o644))
        text = text_of(crt.read_text())
        self.assertIn("CA:TRUE, pathlen:0", text)
        self.assertIn("Certificate Sign, CRL Sign", text)
        self.assertIn("CN=founderizer-hub-ca", text.replace(" = ", "="))
        self.assertIn("prime256v1", text)
        key.unlink()
        with self.assertRaises(hubsetup.Stop):
            hubsetup.cloud_ca(ca, ME, OPENSSL)
        self.assertFalse(key.exists())

    def test_the_hub_ca_takes_each_owner_through_its_folders_descriptor(self):
        """Bug (N6): the CA's lock and each owner are set by a path through the CA folder, which the hub's user can move
        or fill between two of root's steps; or root gives the hub's user a file of root's through a link or a second
        name at hub-ca.crt."""
        ca = self.root + hubsetup.CLOUD_CA
        with patch.object(hubsetup.os, "chown", side_effect=AssertionError("an owner by a path")), \
                patch.object(hubsetup.os, "chmod", side_effect=AssertionError("a mode by a path")):
            self.assertEqual(hubsetup.cloud_ca(ca, ME, OPENSSL), "made")
            self.assertEqual(hubsetup.cloud_ca(ca, ME, OPENSSL), "there")
        crt, victim = Path(ca, "hub-ca.crt"), self.tmp / "roots-own"
        kept = crt.read_bytes()
        victim.write_text("root's\n")
        victim.chmod(0o600)
        for name, make in (("link", os.symlink), ("second name", os.link)):
            crt.unlink()
            make(victim, crt)
            with self.subTest(name=name), self.assertRaises(hubsetup.Stop) as stopped:
                hubsetup.cloud_ca(ca, ME, OPENSSL)
            self.assertIn("hub-ca.crt", str(stopped.exception))
        self.assertEqual((victim.read_text(), stat.S_IMODE(victim.stat().st_mode)), ("root's\n", 0o600))
        crt.unlink()
        crt.write_bytes(kept)
        self.assertEqual(hubsetup.cloud_ca(ca, ME, OPENSSL), "there")

    def test_the_worker_ca_is_made_once_beside_the_hub_ca_and_the_gate_gets_its_certificate_alone(self):
        """Bug (B-48): the two CAs share a key, a CN or a folder; a second run makes a new worker CA; half a CA is made
        again; the hub's CA changes with it; or the gate can read the worker CA's key."""
        self.hub_with_server()
        hub_ca = self.root + hubsetup.CLOUD_CA
        hubs = {name: Path(hub_ca, name).read_bytes() for name in ("hub-ca.key", "hub-ca.crt")}
        ca = Path(self.root + hubsetup.CLOUD_WORKER_CA)
        self.assertEqual(hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL), "made")
        key, crt = ca / "worker-ca.key", ca / "worker-ca.crt"
        before = (key.read_bytes(), crt.read_bytes())
        self.assertEqual(hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL), "there")
        self.assertEqual((key.read_bytes(), crt.read_bytes()), before)
        self.assertEqual({name: Path(hub_ca, name).read_bytes() for name in hubs}, hubs)
        self.assertEqual(sorted(os.listdir(ca)), [".ca-init.lock", "worker-ca.crt", "worker-ca.key"])
        self.assertEqual([stat.S_IMODE(os.lstat(p).st_mode) for p in (ca, key, crt)], [0o700, 0o600, 0o644])
        gates = self.path(hubsetup.CLOUD_GATE_WORKER_CA)
        self.assertEqual((gates.read_bytes(), stat.S_IMODE(os.lstat(gates).st_mode)), (crt.read_bytes(), 0o644))
        text = text_of(crt.read_text())
        for part in ("CA:TRUE, pathlen:0", "Certificate Sign, CRL Sign", "prime256v1"):
            self.assertIn(part, text)
        self.assertIn("CN=founderizer-worker-ca", text.replace(" = ", "="))
        self.assertNotEqual(spki_sha256(crt.read_text(), request=False),
                            spki_sha256(hubs["hub-ca.crt"].decode(), request=False))
        key.unlink()
        with self.assertRaisesRegex(hubsetup.Stop, "only one of worker-ca.key and worker-ca.crt"):
            hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        self.assertFalse(key.exists())

    def test_a_worker_ca_with_the_hub_cas_key_never_reaches_the_gate(self):
        """Bug (B-48): the hub's own CA lies in the worker CA's folder (a copy, a restore), under its own name or under
        the worker CA's, and the gate then takes an owner device's certificate as a server's."""
        self.hub_with_server()
        ca = Path(self.root + hubsetup.CLOUD_WORKER_CA)
        ca.mkdir(mode=0o700)
        for end in (".key", ".crt"):
            shutil.copyfile(self.root + hubsetup.CLOUD_CA + "/hub-ca" + end, ca / ("worker-ca" + end))
        with self.assertRaisesRegex(hubsetup.Stop, "has the name 'founderizer-hub-ca'"):
            hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        (ca / "worker-ca.crt").write_bytes(ca_cert(ca / "worker-ca.key", *CA_EXT))
        with self.assertRaisesRegex(hubsetup.Stop, "has the Hub CA's key"):
            hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        self.assertFalse(self.path(hubsetup.CLOUD_GATE_WORKER_CA).exists())

    def test_a_restored_pair_that_is_not_this_ca_is_never_used_or_given_to_the_gate(self):
        """Bug (B-484): a backup puts another CA's file back, a key that is not the certificate's, or a key whose public
        half alone is the certificate's. Root says "there", the gate gets that certificate, and each certificate that
        the hub signs is refused by every reader."""
        self.hub_with_server()
        ca, gates = Path(self.root + hubsetup.CLOUD_WORKER_CA), self.path(hubsetup.CLOUD_GATE_WORKER_CA)
        self.assertEqual(hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL), "made")
        key, crt = ca / "worker-ca.key", ca / "worker-ca.crt"
        good = {key: key.read_bytes(), crt: crt.read_bytes()}
        other = self.tmp / "other"
        hubsetup.cloud_ca(str(other), ME, OPENSSL, stem="worker-ca", cn="another-ca")
        another, _csr = make_csr(self.tmp, "another")
        p384 = self.tmp / "p384.key"
        ossl("ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", p384)
        for name, files in (("another CN", {key: (other / "worker-ca.key").read_bytes(),
                                            crt: (other / "worker-ca.crt").read_bytes()}),
                            ("another key", {key: another.read_bytes()}),
                            ("only the public half", {key: with_public_half_of(key, another)}),
                            ("a whole pair on another curve", {key: p384.read_bytes(), crt: ca_cert(p384, *CA_EXT)}),
                            ("no key", {key: b"no key\n"}),
                            ("no certificate", {crt: b"no certificate\n"}),
                            ("two certificates", {crt: good[crt] * 2})):
            for path, data in {**good, **files}.items():
                path.write_bytes(data)
            gates.unlink(missing_ok=True)
            with self.subTest(name=name):
                with self.assertRaisesRegex(hubsetup.Stop, r"worker-ca\.(key|crt)"):
                    hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
                self.assertFalse(gates.exists(), "the gate got a CA that was not checked")
                self.assertEqual({path: path.read_bytes() for path in good}, {**good, **files})
        for path, data in good.items():
            path.write_bytes(data)
        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        self.assertEqual(gates.read_bytes(), good[crt])

    def test_a_restored_hub_ca_is_checked_by_the_same_rule(self):
        """Bug (B-484): only the worker CA is checked, and a Hub CA whose key is not its certificate's is taken."""
        ca = Path(self.root + hubsetup.CLOUD_CA)
        hubsetup.cloud_ca(str(ca), ME, OPENSSL)
        another, _csr = make_csr(self.tmp, "another")
        shutil.copyfile(another, ca / "hub-ca.key")
        with self.assertRaisesRegex(hubsetup.Stop, r"hub-ca\.key"):
            hubsetup.cloud_ca(str(ca), ME, OPENSSL)

    def test_a_matching_pair_that_is_no_ca_as_ours_is_never_used_or_given_to_the_gate(self):
        """Bug (B-587): the key is the certificate's and the name is right, but the certificate is no CA, may sign
        another CA, or may not sign certificates. Root says "there", and every reader refuses what the hub signs, or
        takes a CA below ours."""
        self.hub_with_server()
        gates, limits, usage = self.path(hubsetup.CLOUD_GATE_WORKER_CA), *CA_EXT
        self.assertEqual(hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL), "made")
        gates.unlink()
        for stem, folder, cn, again in (
                ("hub-ca", hubsetup.CLOUD_CA, hubsetup.CLOUD_CA_NAME,
                 lambda: hubsetup.cloud_ca(self.root + hubsetup.CLOUD_CA, ME, OPENSSL)),
                ("worker-ca", hubsetup.CLOUD_WORKER_CA, hubsetup.CLOUD_WORKER_CA_NAME,
                 lambda: hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL))):
            key, crt = self.path(f"{folder}/{stem}.key"), self.path(f"{folder}/{stem}.crt")
            made = crt.read_bytes()
            for name, ext in (("no CA", ("basicConstraints = critical,CA:FALSE", usage)),
                              ("no limits", (usage,)),
                              ("no path length", ("basicConstraints = critical,CA:TRUE", usage)),
                              ("a CA below it", ("basicConstraints = critical,CA:TRUE,pathlen:1", usage)),
                              ("limits that a reader may pass over", ("basicConstraints = CA:TRUE,pathlen:0", usage)),
                              ("no usage", (limits,)),
                              ("no signing of certificates", (limits, "keyUsage = critical,cRLSign")),
                              ("a device's usage", (limits, "keyUsage = critical,digitalSignature"))):
                crt.write_bytes(ca_cert(key, *ext, cn=cn))
                with self.subTest(stem=stem, name=name):
                    with self.assertRaisesRegex(hubsetup.Stop, rf"{stem}\.crt"):
                        again()
                    self.assertFalse(gates.exists(), "the gate got a CA that was not checked")
            crt.write_bytes(ca_cert(key, *CA_EXT, cn=cn))       # the same way with our own lines is a CA of ours
            with self.subTest(stem=stem, name="as ours"):
                self.assertIn(again(), ("there", "copied"))
            crt.write_bytes(made)
            gates.unlink(missing_ok=True)

    def test_a_ca_out_of_its_time_is_never_used_or_given_to_the_gate(self):
        """Bug (B-587): a CA whose time is over, or has not come by this server's clock, is "there", and every reader
        refuses each certificate of it. Its first and its last second are inside its time (RFC 5280 4.1.2.5)."""
        self.hub_with_server()
        gates, crt = self.path(hubsetup.CLOUD_GATE_WORKER_CA), self.path(hubsetup.CLOUD_WORKER_CA + "/worker-ca.crt")
        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        first, last = hubsetup.cert_validity(hubsetup._pem(crt.read_text(), "CERTIFICATE"))
        for name, at, good in (("before", first - 1, False), ("the first second", first, True),
                               ("the last second", last, True), ("after", last + 1, False)):
            gates.unlink(missing_ok=True)
            with self.subTest(name=name), patch.object(hubsetup.time, "time", return_value=float(at)):
                if good:
                    self.assertEqual(hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL), "copied")
                else:
                    with self.assertRaisesRegex(hubsetup.Stop, r"worker-ca\.crt"):
                        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
                self.assertEqual(gates.exists(), good)

    def test_a_repair_signs_with_a_checked_p256_key_alone(self):
        """Bug (B-587): a key alone in the CA's folder gets its certificate before anybody looked at the key, so root
        signs with a key on another curve, or with one whose private number is not that of its public half."""
        self.hub_with_server()
        ca, gates = Path(self.root + hubsetup.CLOUD_WORKER_CA), self.path(hubsetup.CLOUD_GATE_WORKER_CA)
        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        key, crt = ca / "worker-ca.key", ca / "worker-ca.crt"
        good, (another, _csr) = key.read_bytes(), make_csr(self.tmp, "another")
        ran, ssl_of = [], hubsetup._ssl

        def recorded(openssl, *args, **more):
            ran.append(args[0])
            return ssl_of(openssl, *args, **more)
        for name, data in (("another curve", ossl("ecparam", "-name", "secp384r1", "-genkey", "-noout")),
                           ("no curve", ossl("genrsa", "2048")),
                           ("only the public half", with_public_half_of(key, another)),
                           ("no key", b"no key\n"),
                           ("our key", good)):
            key.write_bytes(data)
            crt.unlink(missing_ok=True)
            gates.unlink(missing_ok=True)
            ran.clear()
            with self.subTest(name=name), patch.object(hubsetup, "_ssl", recorded):
                if data == good:
                    self.assertEqual(hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL), "repaired")
                    self.assertIn("req", ran)
                else:
                    with self.assertRaisesRegex(hubsetup.Stop, r"worker-ca\.key"):
                        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
                    self.assertNotIn("req", ran, "root signed with a key that nobody checked")
                    self.assertEqual((crt.exists(), gates.exists(), key.read_bytes()), (False, False, data))

    def test_a_key_that_others_can_read_is_closed_before_it_is_read(self):
        """Bug (B-587): a restored key keeps its open mode until the whole pair was checked, and for good when the pair
        is refused: 0600 is set on the open key before its first byte is read, also before a repair."""
        self.hub_with_server()
        ca, gates = Path(self.root + hubsetup.CLOUD_WORKER_CA), self.path(hubsetup.CLOUD_GATE_WORKER_CA)
        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        key, crt = ca / "worker-ca.key", ca / "worker-ca.crt"
        pread, modes = os.pread, []

        def read(fd, *args):
            info = os.fstat(fd)
            if info.st_ino == key.stat().st_ino:
                modes.append(stat.S_IMODE(info.st_mode))
            return pread(fd, *args)
        for name, harm, said in (("there", lambda: None, "there"),
                                 ("a repair", lambda: (crt.unlink(), gates.unlink()), "repaired"),
                                 ("refused", lambda: crt.write_bytes(b"no certificate\n"), None)):
            harm()
            key.chmod(0o644)
            modes.clear()
            with self.subTest(name=name), patch.object(hubsetup.os, "pread", read):
                if said:
                    self.assertEqual(hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL), said)
                else:
                    with self.assertRaises(hubsetup.Stop):
                        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
                self.assertEqual(set(modes), {0o600}, "the key was read while others could read it too")
                self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)

    def test_a_restored_key_gets_its_mode_back(self):
        """Bug (B-484): a restore leaves the CA's key readable by others, and the next pass keeps it so."""
        ca = Path(self.root + hubsetup.CLOUD_WORKER_CA)
        for owner in (ME, None):
            with self.subTest(owner=owner):
                hubsetup.cloud_ca(str(ca), owner, OPENSSL, stem="worker-ca", cn=hubsetup.CLOUD_WORKER_CA_NAME)
                (ca / "worker-ca.key").chmod(0o644)
                (ca / "worker-ca.crt").chmod(0o666)
                hubsetup.cloud_ca(str(ca), owner, OPENSSL, stem="worker-ca", cn=hubsetup.CLOUD_WORKER_CA_NAME)
                self.assertEqual([stat.S_IMODE((ca / f"worker-ca.{end}").stat().st_mode) for end in ("key", "crt")],
                                 [0o600, 0o644])

    def test_a_ca_that_the_gate_knows_is_never_made_again(self):
        """Bug (B-484): the certificate or the whole folder is lost on a hub whose gate has the CA already, and root
        makes another one, so every server's certificate is refused at once; or the stop does not say what to do."""
        self.hub_with_server()
        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        ca, gates = Path(self.root + hubsetup.CLOUD_WORKER_CA), self.path(hubsetup.CLOUD_GATE_WORKER_CA)
        known = gates.read_bytes()
        for lost in ("worker-ca.crt", "worker-ca.key"):         # first one of the two, then both
            (ca / lost).unlink()
            with self.subTest(lost=lost):
                with self.assertRaises(hubsetup.Stop) as stopped:
                    hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
                self.assertIn(hubsetup.CLOUD_GATE_WORKER_CA, str(stopped.exception))
                self.assertFalse((ca / lost).exists())
                self.assertEqual(gates.read_bytes(), known)

    def test_the_gates_copy_comes_back_when_the_ca_is_there(self):
        """Bug: the gate's copy is lost or closed to the gate, and a pass that finds the CA leaves the gate without
        it."""
        self.hub_with_server()
        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        gates, crt = self.path(hubsetup.CLOUD_GATE_WORKER_CA), self.path(hubsetup.CLOUD_WORKER_CA + "/worker-ca.crt")
        kept = crt.read_bytes()
        for name, harm in (("lost", gates.unlink), ("mode", lambda: gates.chmod(0o600))):
            harm()
            with self.subTest(name=name):
                hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
                self.assertEqual((gates.read_bytes(), stat.S_IMODE(gates.stat().st_mode)), (kept, 0o644))
                self.assertEqual(crt.read_bytes(), kept)

    def test_a_gates_copy_that_is_another_one_stays_and_stops_the_step(self):
        """Bug (B-587): a valid worker CA that is not the one of the gate's copy replaces that copy with no word, so the
        gate would trust another CA at its next start and refuse every server that has a certificate already. What is
        in the copy decides nothing: a person looks at each copy that is not this CA's certificate alone."""
        self.hub_with_server()
        hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
        gates, ca = self.path(hubsetup.CLOUD_GATE_WORKER_CA), Path(self.root + hubsetup.CLOUD_WORKER_CA)
        files = {path: path.read_bytes() for path in (ca / "worker-ca.key", ca / "worker-ca.crt")}
        ours, (another, _csr) = files[ca / "worker-ca.crt"], make_csr(self.tmp, "another")
        theirs = ca_cert(another, *CA_EXT)
        for name, copy in (("another CA", theirs), ("this CA and another", ours + theirs), ("no certificate", b"x\n"),
                           ("nothing", b"")):
            gates.write_bytes(copy)
            with self.subTest(name=name):
                with self.assertRaises(hubsetup.Stop) as stopped:
                    hubsetup.cloud_worker_ca(self.root, ME, ME, OPENSSL)
                self.assertIn(f"remove {hubsetup.CLOUD_GATE_WORKER_CA}", str(stopped.exception))
                self.assertEqual(gates.read_bytes(), copy)
                self.assertEqual({path: path.read_bytes() for path in files}, files)

    def test_the_hubs_user_gets_the_ca_and_root_keeps_the_gates_copy(self):
        """Bug: the two owners are swapped or are one: the hub cannot sign with the key, or its user can change the CA
        that the gate trusts. Each owner is read at fchown, because a test does not run as root."""
        self.hub_with_server()
        owners, hubs, roots = {}, (4001, 4002), (5001, 5002)

        def fchown(fd, uid, gid):
            owners[os.fstat(fd).st_ino] = (uid, gid)
        with patch.object(hubsetup.os, "fchown", fchown):
            hubsetup.cloud_worker_ca(self.root, hubs, roots, OPENSSL)
        ca = Path(self.root + hubsetup.CLOUD_WORKER_CA)
        for path, want in ((ca, hubs), (ca / "worker-ca.key", hubs), (ca / "worker-ca.crt", hubs),
                           (ca / ".ca-init.lock", hubs), (self.path(hubsetup.CLOUD_GATE_WORKER_CA), roots)):
            with self.subTest(path=path.name):
                self.assertEqual(owners.get(path.stat().st_ino), want)


class FirstBoot(FleetCase):
    """The two CAs of a new hub."""

    def test_each_first_boot_gives_the_cas_to_the_hubs_user_and_the_gates_copies_to_root(self):
        """Bug (B-587): the first boot swaps the two owners, or leaves a CA that is there with the owner that a restore
        gave it, so the hub cannot sign or its user can change what the gate trusts."""
        hubs, gate, roots = (4001, 4002), (4003, 4004), (5001, 5002)
        users = {hubsetup.CLOUD_GATE_USER: gate, "root": roots}
        want = {hubsetup.CLOUD_GATE_CA: roots, hubsetup.CLOUD_GATE_WORKER_CA: roots}
        for folder, stem in ((hubsetup.CLOUD_CA, "hub-ca"), (hubsetup.CLOUD_WORKER_CA, "worker-ca")):
            want.update({path: hubs for path in (folder, f"{folder}/.ca-init.lock", f"{folder}/{stem}.key",
                                                 f"{folder}/{stem}.crt")})
        with other_users() as owners:
            for states in (("made", "made"), ("there", "copied")):
                done = self.first_boot(account=lambda name: users.get(name, hubs))
                with self.subTest(states=states):
                    self.assertEqual((done["ca"], done["worker_ca"]), states)
                    self.assertEqual({path: owners.get(self.path(path).stat().st_ino) for path in want}, want)
                for path in want:       # a restore as another user, before the second run
                    owners[self.path(path).stat().st_ino] = (6001, 6002)

    def test_the_first_boot_makes_the_worker_ca_once_and_no_route_uses_it_yet(self):
        """Bug (B-48, step 1): a new hub has no worker CA, a second run makes another one, or the CA is in use before
        its gate is: in the gate's unit, in hub.json or in what the platform is told."""
        self.assertEqual(self.first_boot()["worker_ca"], "made")
        paths = [hubsetup.CLOUD_WORKER_CA + "/worker-ca.key", hubsetup.CLOUD_WORKER_CA + "/worker-ca.crt",
                 hubsetup.CLOUD_GATE_WORKER_CA]
        made = [self.path(p).read_bytes() for p in paths]
        self.assertEqual(made[1], made[2])
        unit = self.path(hubsetup.CLOUD_UNITS + "/" + hubsetup.CLOUD_GATE_SERVICE).read_text()
        for text in (unit, self.path(hubsetup.CLOUD_HUB).read_text(), json.dumps(self.posts)):
            self.assertNotIn("worker-ca", text)
        self.assertNotIn(made[1].decode(), [body.get("hub_ca_pem") for _url, body in self.posts])
        self.assertEqual(self.first_boot()["worker_ca"], "there")
        self.assertEqual([self.path(p).read_bytes() for p in paths], made)

    def test_a_first_boot_that_stopped_between_a_key_and_its_certificate_is_finished_by_the_next(self):
        """Bug (B-484): the server stops after a CA's key is written and before its certificate is: every later first
        boot refuses the half CA, and the new hub never comes up. The gate has no copy yet, so no certificate of this
        CA is out, and the certificate is made again from the same key."""
        put, keys = hubsetup.cloud_put, {}
        folders = {"hub-ca": hubsetup.CLOUD_CA, "worker-ca": hubsetup.CLOUD_WORKER_CA}
        for stem, folder in folders.items():
            def stops(path, *args, last=stem + ".crt", **more):
                if path == last:
                    raise hubsetup.Stop("the server stopped here")
                return put(path, *args, **more)
            # the second turn passes the Hub CA that the first one left half made
            with patch.object(hubsetup, "cloud_put", stops), self.assertRaisesRegex(hubsetup.Stop, "stopped here"):
                self.first_boot()
            keys[stem] = self.path(f"{folder}/{stem}.key").read_bytes()
            self.assertFalse(self.path(f"{folder}/{stem}.crt").exists())
        done = self.first_boot()
        self.assertEqual((done["ca"], done["worker_ca"], done["callback"]), ("there", "repaired", "taken"))
        for stem, gates in (("hub-ca", hubsetup.CLOUD_GATE_CA), ("worker-ca", hubsetup.CLOUD_GATE_WORKER_CA)):
            with self.subTest(stem=stem):
                self.assertEqual(self.path(f"{folders[stem]}/{stem}.key").read_bytes(), keys[stem])
                pem = self.path(f"{folders[stem]}/{stem}.crt").read_text()
                self.assertEqual(self.path(gates).read_text(), pem)
                text = text_of(pem)
                self.assertIn(f"CN=founderizer-{stem}", text.replace(" = ", "="))
                self.assertIn("CA:TRUE, pathlen:0", text)
                self.assertEqual(ossl("x509", "-pubkey", "-noout", data=pem.encode()),
                                 ossl("pkey", "-pubout", data=keys[stem]))


class Maintenance(CloudCase):
    """A hub whose first boot was before the worker CA gets it from root's maintenance, before the gate's own step."""

    def setUp(self):
        super().setUp()
        self.hub_with_server()
        self.kit = self.tmp / "kit"
        self.kit.mkdir()
        self.program, self.unit = self.path(hubsetup.CLOUD_GATE_PROGRAM), self.path(
            hubsetup.CLOUD_UNITS + "/" + hubsetup.CLOUD_GATE_SERVICE)
        for one in (self.program, self.unit):
            one.parent.mkdir(parents=True, exist_ok=True)
        self.release = (KIT / "cloud_gate.py").read_bytes()
        self.program.write_bytes(self.release)
        self.unit.write_text(hubsetup.cloud_gate_unit(HOST, PUBLIC))
        self.ca = self.path(hubsetup.CLOUD_WORKER_CA)
        self.gates = self.path(hubsetup.CLOUD_GATE_WORKER_CA)

    def maintain(self, root_ids=ME, active=("active",)):
        """`cloud-gate-update` whole, as root's maintenance runs it, with this case's folder for `/`. Returns the lines
        it said; `at_gate` is what the gate's step found at the worker CA's copy, and `system`, whose gate is `active`,
        what it ran."""
        (self.kit / "cloud_gate.py").write_bytes(self.release)
        self.system, self.at_gate, self.said[:] = System(active=active), [], []
        gate, worker = hubsetup.maintain_cloud_gate, getattr(hubsetup, "maintain_cloud_worker_ca", None)

        def gate_step():
            self.at_gate.append(self.gates.read_bytes() if self.gates.exists() else None)
            return gate(str(self.kit), run=self.system, root=self.root, owned=lambda kit: True, python=sys.executable,
                        sleep=lambda seconds: None)
        with patch.object(hubsetup, "as_root"), patch.object(hubsetup, "cloud_own_tree"), \
                patch.object(hubsetup, "cloud_account", return_value=root_ids), \
                patch.object(hubsetup, "cloud_setup_lock", lambda *args, **more: contextlib.nullcontext()), \
                patch.object(hubsetup, "KIT", hubsetup.ROOT_KIT), \
                patch.object(hubsetup, "maintain_cloud_gate", gate_step), \
                patch.object(hubsetup, "maintain_cloud_worker_ca", create=True,
                             new=lambda **more: worker(self.root, openssl=OPENSSL, **more)):
            self.assertEqual(hubsetup.main(["cloud-gate-update"]), 0)
        self.assertEqual(len(self.at_gate), 1, "the gate's own step runs in each pass")
        return list(self.said)

    def files(self):
        """Each file of the worker CA and its copy: its bytes, its mode, and the file itself (never written again)."""
        return {str(p): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode), p.stat().st_ino, p.stat().st_mtime_ns)
                for p in (self.ca / "worker-ca.key", self.ca / "worker-ca.crt", self.gates)}

    def test_a_hub_from_before_gets_the_ca_and_the_gates_copy_once_and_before_the_gate_step(self):
        """Bug (B-48): only a first boot makes the worker CA, so the gate of each hub from before names a file that is
        not there, does not stay up and is left alone until the next release; or each pass makes the CA again."""
        self.assertFalse(self.ca.exists())
        said = self.maintain()
        self.assertTrue(self.gates.exists(), "the hub has no worker CA after its maintenance")
        self.assertEqual(self.at_gate, [(self.ca / "worker-ca.crt").read_bytes()], "the gate's step ran first")
        self.assertEqual(said, ["the worker CA: made"])
        self.assertEqual(self.mode(hubsetup.CLOUD_WORKER_CA), 0o700)
        made = self.files()
        self.assertEqual([one[1] for one in made.values()], [0o600, 0o644, 0o644])
        self.assertEqual(self.system.orders(), [], "the gate is not touched")
        self.assertEqual(self.maintain(), [], "a second pass has nothing to say")
        self.assertEqual(self.files(), made)
        self.assertEqual(self.system.orders(), [])
        self.gates.unlink()
        self.assertEqual(self.maintain(), ["the worker CA: copied"])
        self.assertEqual(self.gates.read_bytes(), made[str(self.gates)][0])

    def test_each_pass_gives_the_ca_to_the_hubs_user_and_the_gates_copy_to_root(self):
        """Bug (B-587): root's maintenance gives the worker CA to root, or the gate's copy to the hub's user, or leaves
        a CA that is there with the owner that a restore gave it. The hub's user is the owner of the Hub CA's
        folder."""
        hubs, roots, ca = (4001, 4002), (5001, 5002), hubsetup.CLOUD_WORKER_CA
        want = {**{path: hubs for path in (ca, ca + "/.ca-init.lock", ca + "/worker-ca.key", ca + "/worker-ca.crt")},
                hubsetup.CLOUD_GATE_WORKER_CA: roots}
        with other_users() as owners:
            owners[self.path(hubsetup.CLOUD_CA).stat().st_ino] = hubs
            for said in (["the worker CA: made"], ["the worker CA: copied"], []):
                with self.subTest(said=said):
                    self.assertEqual(self.maintain(root_ids=roots), said)
                    self.assertEqual({path: owners.get(self.path(path).stat().st_ino) for path in want}, want)
                for path in want if said != ["the worker CA: copied"] else ():      # a restore as another user
                    owners[self.path(path).stat().st_ino] = (6001, 6002)

    def test_another_worker_ca_leaves_the_gate_as_it_is_until_a_person_chose_one(self):
        """Bug (B-587): a backup of another hub, or an old one, puts a whole and valid worker CA back, and root's next
        pass gives it to the gate. The line names the two ways out, and each of them ends the stop.

        The owner's gate takes nothing of the worker CA (its unit names the Hub CA alone), so this stop never keeps the
        owner out: a gate that runs is read and no more, and one that is down starts with the files that it had."""
        self.maintain()
        mine = {path: path.read_bytes() for path in (self.ca / "worker-ca.key", self.ca / "worker-ca.crt")}
        copy, before = self.gates.read_bytes(), (self.program.read_bytes(), self.unit.read_bytes())
        other = self.tmp / "other"
        hubsetup.cloud_ca(str(other), ME, OPENSSL, stem="worker-ca", cn=hubsetup.CLOUD_WORKER_CA_NAME)
        theirs = {path: (other / path.name).read_bytes() for path in mine}

        def put(files):
            for path, data in files.items():
                path.write_bytes(data)
        put(theirs)
        self.assertNotIn(b"worker-ca", before[1])
        read, start = System.READING, hubsetup.cloud_gate_fresh() + f"systemctl start {hubsetup.CLOUD_GATE_SERVICE}"
        for active, line, scripts in (
                (("active",), [], [read]),
                (("inactive", "inactive", "active"),
                 ["the cloud gate was down, and root's maintenance started it again"], [read, read, start, read]),
                (("active",), [], [read])):
            with self.subTest(active=active):
                said = self.maintain(active=active)
                self.assertEqual(said[1:], line)
                for part in ("the worker CA is not ready", "back from a backup",
                             f"remove {hubsetup.CLOUD_GATE_WORKER_CA}"):
                    self.assertIn(part, said[0])
                self.assertEqual((self.gates.read_bytes(), self.at_gate, self.system.scripts), (copy, [copy], scripts))
                self.assertEqual((self.program.read_bytes(), self.unit.read_bytes()), before)
        put(mine)                                               # the first way: the gate's CA comes back
        self.assertEqual(self.maintain(), [])
        put(theirs)                                             # the second: the gate's copy goes
        self.gates.unlink()
        self.assertEqual(self.maintain(), ["the worker CA: copied"])
        self.assertEqual(self.gates.read_bytes(), theirs[self.ca / "worker-ca.crt"])

    def test_a_worker_ca_that_cannot_be_made_leaves_the_gate_as_it_is_and_its_step_runs(self):
        """Bug (B-48): a fault of the worker CA, one that nobody thought of too, ends the step: the gate stops, changes,
        or gets no release any more."""
        before = (self.program.read_bytes(), self.unit.read_bytes())

        def half():
            self.ca.mkdir(mode=0o700)
            (self.ca / "worker-ca.crt").write_text("no certificate\n")

        def link():
            shutil.rmtree(self.ca)
            self.ca.symlink_to(self.tmp)
        for name, harm in (("half a CA", half), ("a link for its folder", link)):
            harm()
            with self.subTest(name=name):
                said = self.maintain()
                self.assertEqual(len(said), 1, said)
                self.assertIn("the worker CA is not ready", said[0])
                self.assertEqual((self.program.read_bytes(), self.unit.read_bytes()), before)
                self.assertEqual((self.at_gate, self.system.orders()), ([None], []))
        self.ca.unlink()
        self.release += b"\n# the next release\n"
        with patch.object(hubsetup, "cloud_worker_ca", side_effect=RuntimeError("a fault of its own")):
            said = self.maintain()
        self.assertEqual(len(said), 2, said)
        self.assertIn("RuntimeError: a fault of its own", said[0])
        self.assertIn("runs the program of the hub's release", said[1])
        self.assertEqual(self.program.read_bytes(), self.release)

    def test_a_machine_with_no_cloud_hub_gets_no_worker_ca(self):
        """Bug: root's maintenance makes a CA on a server that is no cloud hub."""
        self.path(hubsetup.CLOUD_HUB).unlink()
        self.assertEqual(self.maintain(), [])
        self.assertFalse(self.ca.exists())
