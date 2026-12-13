import hashlib
import io
import json
import os
import runpy
import tarfile
import tempfile
import unittest
from pathlib import Path, PurePosixPath

ASSEMBLER = runpy.run_path(str(Path(__file__).with_name("assemble-preview-oci.py")))
INDEX = ASSEMBLER["INDEX"]
MANIFEST = ASSEMBLER["MANIFEST"]


@unittest.skipUnless(hasattr(os, "getuid"), "OCI archives are assembled on Linux")
class AssemblePreviewOciTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.directory / "preview.oci.tar"
        self.blobs = {}
        self.images = {}

    def write_source(self, arch, *, corrupt_layer=False):
        path = self.directory / f"altkeeper-{arch}.oci.tar"
        with tarfile.open(path, "w") as archive:
            def add(name, data):
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))

            def blob(media_type, data):
                digest = "sha256:" + hashlib.sha256(data).hexdigest()
                name = "blobs/" + digest.replace(":", "/")
                self.blobs[name] = data
                add(name, b"!" * len(data) if corrupt_layer and media_type.endswith("layer.v1.tar") else data)
                return {"mediaType": media_type, "digest": digest, "size": len(data)}

            config = blob("application/vnd.oci.image.config.v1+json",
                          json.dumps({"os": "linux", "architecture": arch}).encode())
            layer = blob("application/vnd.oci.image.layer.v1.tar", b"synthetic layer bytes")
            manifest = {"schemaVersion": 2, "mediaType": MANIFEST, "config": config, "layers": [layer]}
            descriptor = blob(MANIFEST, json.dumps(manifest).encode())
            self.images[arch] = descriptor
            add("index.json", json.dumps({"schemaVersion": 2, "manifests": [descriptor]}).encode())

    def test_preserves_blobs_and_writes_runner_owned_layout(self):
        for arch in ("amd64", "arm64"):
            self.write_source(arch)
        ASSEMBLER["assemble"](self.directory, self.output)

        with tarfile.open(self.output) as archive:
            directories = {"."}
            files = {}
            for entry in archive:
                self.assertEqual((entry.uid, entry.gid), (os.getuid(), os.getgid()), entry.name)
                self.assertEqual((entry.uname, entry.gname), ("", ""), entry.name)
                self.assertIn(str(PurePosixPath(entry.name).parent), directories)
                if entry.isdir():
                    self.assertEqual(entry.mode, 0o755)
                    directories.add(entry.name)
                else:
                    self.assertTrue(entry.isfile())
                    self.assertEqual(entry.mode, 0o644)
                    with archive.extractfile(entry) as data:
                        files[entry.name] = data.read()

        self.assertEqual(directories, {".", "blobs", "blobs/sha256"})
        self.assertEqual(json.loads(files.pop("oci-layout")), {"imageLayoutVersion": "1.0.0"})
        [reference] = json.loads(files.pop("index.json"))["manifests"]
        index_data = files.pop("blobs/" + reference["digest"].replace(":", "/"))
        self.assertEqual(reference["size"], len(index_data))
        self.assertEqual(reference["digest"], "sha256:" + hashlib.sha256(index_data).hexdigest())
        self.assertEqual(reference["annotations"], {"org.opencontainers.image.ref.name": "preview"})
        index = json.loads(index_data)
        self.assertEqual(index["mediaType"], INDEX)
        self.assertEqual(index["manifests"], [
            {**self.images[arch], "platform": {"os": "linux", "architecture": arch}}
            for arch in ("amd64", "arm64")
        ])
        self.assertEqual(files, self.blobs)

    def test_rejects_corrupted_layer_bytes(self):
        self.write_source("amd64", corrupt_layer=True)
        self.write_source("arm64")
        with self.assertRaisesRegex(ValueError, "OCI integrity check failed"):
            ASSEMBLER["assemble"](self.directory, self.output)


if __name__ == "__main__":
    unittest.main()
