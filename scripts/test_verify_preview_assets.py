import hashlib
import runpy
import tempfile
import unittest
from pathlib import Path


VERIFIER = runpy.run_path(str(Path(__file__).with_name("verify-preview-assets.py")))
TAG = "v0.6.0-plus.1"


class VerifyPreviewAssetsTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.name = f"AltKeeper-{TAG}-Windows-x64.zip"
        self.checksum = self.directory / f"{self.name}.sha256"
        self.manifest = self.directory / "SHA256SUMS"
        self.digests = {}
        for suffix in VERIFIER["SUFFIXES"]:
            name = f"AltKeeper-{TAG}-{suffix}"
            data = f"synthetic archive contents for {suffix}".encode("ascii")
            digest = hashlib.sha256(data).hexdigest()
            self.digests[name] = digest
            (self.directory / name).write_bytes(data)
            (self.directory / f"{name}.sha256").write_bytes(f"{digest}  {name}\n".encode("ascii"))

    def verify(self):
        VERIFIER["verify"](TAG, self.directory)

    def test_text_mode_creates_a_complete_manifest(self):
        self.verify()
        expected = "".join(f"{digest}  {name}\n" for name, digest in sorted(self.digests.items()))
        self.assertEqual(self.manifest.read_bytes(), expected.encode("ascii"))

    def test_binary_mode_accepts_crlf_and_preserves_the_manifest(self):
        digest = self.digests[self.name]
        self.checksum.write_bytes(f"{digest.upper()} *{self.name}\r\n".encode("ascii"))
        expected = "".join(f"{digest} *{name}\r\n" for name, digest in self.digests.items()).encode("ascii")
        self.manifest.write_bytes(expected)
        self.verify()
        self.assertEqual(self.manifest.read_bytes(), expected)

    def test_rejects_a_path_instead_of_a_basename(self):
        for name in (f"./{self.name}", f"elsewhere/{self.name}", f"elsewhere\\{self.name}", f"*{self.name}"):
            with self.subTest(name=name):
                self.checksum.write_bytes(f"{self.digests[self.name]} *{name}\n".encode("ascii"))
                with self.assertRaisesRegex(ValueError, "Checksum failed"):
                    self.verify()

    def test_rejects_changed_bytes(self):
        (self.directory / self.name).write_bytes(b"changed archive contents")
        with self.assertRaisesRegex(ValueError, "Checksum failed"):
            self.verify()

    def test_rejects_duplicate_and_malformed_entries(self):
        valid = f"{self.digests[self.name]} *{self.name}\n"
        for entries, error in ((valid + valid, "Duplicate"), (f"{self.digests[self.name]} {self.name}\n", "Invalid")):
            with self.subTest(error=error):
                self.checksum.write_bytes(entries.encode("ascii"))
                with self.assertRaisesRegex(ValueError, error):
                    self.verify()

    def test_rejects_an_incomplete_manifest(self):
        self.manifest.write_bytes(f"{self.digests[self.name]} *{self.name}\n".encode("ascii"))
        with self.assertRaisesRegex(ValueError, "SHA256SUMS does not match"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
