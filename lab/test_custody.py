"""Directed offline checks. The independent Git ref is in a temp bare repo."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import custody as lab


SHA = "e" * 40
REF = "refs/heads/custody-ledger"
ZERO = "0" * 40
SCRIPT = Path(lab.__file__).resolve()


class CustodyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.key = self.root / "ephemeral-fictional-ed25519"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
                       check=True, capture_output=True)
        self.pin = self.key.with_suffix(".pub").read_text(encoding="ascii")
        self.gitdir = self.root / "independent.git"
        self.git("init", "--bare", "--object-format=sha1")
        self.seed = self.commit(lab.sign(self.key, lab.ready(SHA)), "seed")
        self.assertEqual(self.cas(ZERO, self.seed), 0)

    def git(self, *args, data=None, check=True):
        return subprocess.run(
            ["git", "--git-dir", str(self.gitdir),
             "-c", "user.name=Fiction", "-c", "user.email=fiction@example.invalid", *args],
            input=data, capture_output=True, check=check,
        )

    def head(self):
        return self.git("rev-parse", REF).stdout.decode().strip()

    def commit(self, state, message, parent=None, result=None):
        records = {"state.json": state}
        if result is not None:
            records[lab.RESULT] = result
        entries = []
        for name, value in records.items():
            oid = self.git("hash-object", "-w", "--stdin", data=lab.wire(value)).stdout.strip()
            entries.append(b"100644 blob " + oid + b"\t" + name.encode("ascii") + b"\n")
        tree = self.git("mktree", data=b"".join(entries)).stdout.decode().strip()
        parents = ["-p", parent] if parent else []
        return self.git("commit-tree", tree, *parents, "-m", message).stdout.decode().strip()

    def cas(self, before, after):
        return self.git("update-ref", REF, after, before, check=False).returncode

    def state(self):
        raw = self.git("show", f"{REF}:state.json").stdout
        return lab.verify(self.pin, lab.parse(raw))

    def cli(self, *args):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), *map(str, args)],
                              capture_output=True, check=True)

    def prepare_and_expose(self, directory):
        lab.initialize(directory, self.state(), SHA, 1701, 1)
        request = lab.read(directory / lab.OFFER)
        source = self.root / "ready.json"
        source.write_bytes(self.git("show", f"{REF}:state.json").stdout)
        exposed = self.root / "exposed.json"
        self.cli("expose", "--key", self.key, "--state", source,
                 "--input", directory / lab.OFFER, "--out", exposed)
        new = self.commit(lab.read(exposed), "authorize ordinal 1", self.seed)
        self.assertEqual(self.cas(self.seed, new), 0)
        return request, new, exposed

    def test_accepts_verified_artifact_and_signed_exact_ack(self):
        directory = self.root / "worker"
        request, exposed_oid, exposed = self.prepare_and_expose(directory)
        result = lab.write_effect(directory, request, self.state())
        artifact = self.root / "result.zip"
        with zipfile.ZipFile(artifact, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(directory / lab.RESULT, lab.RESULT)
        archive_digest = lab.digest(artifact.read_bytes())
        unpacked = self.root / "downloaded.json"
        self.cli("unpack", artifact, lab.RESULT, archive_digest, unpacked)
        self.assertEqual(lab.read(unpacked), result)
        ack = self.root / "ack.json"
        self.cli("ack", "--key", self.key, "--state", exposed, "--input", unpacked,
                 "--artifact-id", 7620, "--artifact-sha256", archive_digest, "--out", ack)
        ack_oid = self.commit(lab.read(ack), "ack and original", exposed_oid, result=result)
        self.assertEqual(self.cas(exposed_oid, ack_oid), 0)
        lab.check_ack(self.state(), request, result, 7620, archive_digest)
        self.assertEqual(lab.result_original(result, request),
                         (directory / "effect.json").read_bytes())
        self.assertEqual(self.git("show", f"{REF}:result.json").stdout, lab.wire(result))
        with self.assertRaises(lab.Closed):
            lab.check_ack(self.state(), request, result, 7621, archive_digest)
        forged = lab.read(ack)
        forged["event"]["run"] = 1702
        with self.assertRaises(lab.Closed):
            lab.verify(self.pin, forged)

    def test_two_independent_reservations_cannot_both_win_the_git_cas(self):
        offers = [lab.offer(SHA, 1701, 1, "1" * 32), lab.offer(SHA, 1702, 1, "2" * 32)]
        candidates = [
            self.commit(lab.sign(self.key, lab.exposure(lab.ready(SHA), request)),
                        str(request["run"]), self.seed)
            for request in offers
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda oid: self.cas(self.seed, oid), candidates))
        self.assertEqual(outcomes.count(0), 1)
        self.assertEqual(self.head(), candidates[outcomes.index(0)])
        self.assertEqual(self.state()["state"], "EXPOSED")
        with self.assertRaises(lab.Closed):
            lab.exposure(self.state(), offers[1])

    def test_process_loss_after_effect_and_replacement_use_remote_state(self):
        directory = self.root / "worker"
        request, exposed_oid, _ = self.prepare_and_expose(directory)
        # Process intentionally exits after closing effect.json and before result.json.
        child = subprocess.run(
            [sys.executable, "-B", "-c", """
import os
from pathlib import Path
import subprocess
import sys
import custody
worker, gitdir, ref, pin = sys.argv[1:]
raw = subprocess.check_output(['git', '--git-dir', gitdir, 'show', ref + ':state.json'])
state = custody.verify(Path(pin).read_text(), custody.parse(raw))
folder = Path(worker)
custody.write_effect(folder, custody.read(folder / custody.OFFER), state,
                     after_effect=lambda: os._exit(73))
""", str(directory), str(self.gitdir), REF, str(self.key.with_suffix(".pub"))],
            cwd=SCRIPT.parent, capture_output=True,
        )
        self.assertEqual(child.returncode, 73, child.stderr)
        self.assertTrue((directory / "effect.json").exists())
        self.assertFalse((directory / lab.RESULT).exists())
        self.assertEqual(self.head(), exposed_oid)
        self.assertEqual(self.state()["state"], "EXPOSED")
        with patch("custody.time.monotonic", side_effect=[0, 0, 2]), patch("custody.time.sleep"):
            with self.assertRaisesRegex(lab.Closed, "deadline expired"):
                lab.wait_state(self.state, previous=self.state(),
                               wanted=lambda state: state["state"] == "ACK", deadline=1)
        with self.assertRaises(FileExistsError):
            lab.write_effect(directory, request, self.state())

        new_worker = self.root / "replacement"
        replacement = subprocess.run(
            [sys.executable, "-B", "-c", """
from pathlib import Path
import subprocess
import sys
import custody
worker, gitdir, ref, pin, sha = sys.argv[1:]
raw = subprocess.check_output(['git', '--git-dir', gitdir, 'show', ref + ':state.json'])
state = custody.verify(Path(pin).read_text(), custody.parse(raw))
try:
    custody.initialize(Path(worker), state, sha, 1701, 1)
except custody.Closed:
    raise SystemExit(2)
""", str(new_worker), str(self.gitdir), REF, str(self.key.with_suffix(".pub")), SHA],
            cwd=SCRIPT.parent, capture_output=True,
        )
        self.assertEqual(replacement.returncode, 2, replacement.stderr)
        self.assertFalse(new_worker.exists())
        self.assertEqual(self.head(), exposed_oid)
        self.assertEqual(list(self.root.rglob("effect.json")), [directory / "effect.json"])

    def test_artifact_digest_and_archive_boundary_fail_closed(self):
        archive = self.root / "invalid.zip"
        with zipfile.ZipFile(archive, "w") as fixture:
            fixture.writestr("../offer.json", b"{}")
        with self.assertRaises(lab.Closed):
            lab.unpack(archive, lab.OFFER, "0" * 64)
        with self.assertRaises(lab.Closed):
            lab.unpack(archive, lab.OFFER, lab.digest(archive.read_bytes()))


if __name__ == "__main__":
    unittest.main()
