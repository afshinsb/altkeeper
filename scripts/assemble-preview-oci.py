"""Merge and verify the two native BuildKit OCI exports."""

import hashlib
import io
import json
import os
import re
import sys
import tarfile
from pathlib import Path

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
TAG_ANNOTATION = "org.opencontainers.image.ref.name"


def read(archive, name):
    member = archive.getmember(name)
    if not member.isfile():
        raise ValueError(f"Expected a regular tar member at {name}.")
    with archive.extractfile(member) as source:
        return source.read()


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write(archive, name, data=None):
    entry = tarfile.TarInfo(name)
    entry.uid = os.getuid()
    entry.gid = os.getgid()
    entry.uname = entry.gname = ""
    if data is None:
        entry.type = tarfile.DIRTYPE
        entry.mode = 0o755
        archive.addfile(entry)
        return
    entry.size = len(data)
    entry.mode = 0o644
    archive.addfile(entry, io.BytesIO(data))


def assemble(directory, output):
    fingerprints = set()
    with tarfile.open(output, "w") as destination:
        # Older Skopeo versions try to chown implied parent directories to root.
        write(destination, "blobs")
        write(destination, "blobs/sha256")

        def copy_blob(source, descriptor):
            digest = descriptor["digest"]
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                raise ValueError("Invalid OCI digest.")
            name = "blobs/sha256/" + digest.removeprefix("sha256:")
            data = read(source, name)
            if descriptor["size"] != len(data) or sha(data) != digest:
                raise ValueError(f"OCI integrity check failed for {digest}.")
            if digest not in fingerprints:
                write(destination, name, data)
                fingerprints.add(digest)
            return data

        manifests = []
        for arch in ("amd64", "arm64"):
            with tarfile.open(directory / f"altkeeper-{arch}.oci.tar") as source:
                entries = json.loads(read(source, "index.json"))["manifests"]
                if len(entries) != 1 or entries[0]["mediaType"] != MANIFEST:
                    raise ValueError("Each native archive must contain exactly one OCI image.")
                descriptor = entries[0]
                image = json.loads(copy_blob(source, descriptor))
                config = json.loads(copy_blob(source, image["config"]))
                if (config["os"], config["architecture"]) != ("linux", arch):
                    raise ValueError(f"Image config does not match the expected linux/{arch} platform.")
                for item in image["layers"]:
                    copy_blob(source, item)
                manifests.append({
                    "mediaType": MANIFEST,
                    "size": descriptor["size"],
                    "digest": descriptor["digest"],
                    "platform": {"os": "linux", "architecture": arch},
                })

        index = json.dumps({
            "schemaVersion": 2, "mediaType": INDEX, "manifests": manifests,
        }, separators=(",", ":")).encode()
        digest = sha(index)
        write(destination, "blobs/sha256/" + digest.removeprefix("sha256:"), index)
        write(destination, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        write(destination, "index.json", json.dumps({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": INDEX, "size": len(index), "digest": digest,
                "annotations": {TAG_ANNOTATION: "preview"},
            }],
        }).encode())
    print(f"Verified linux/amd64 and linux/arm64 OCI index {digest}.")


if __name__ == "__main__":
    assemble(Path(sys.argv[1]), Path(sys.argv[2]))
