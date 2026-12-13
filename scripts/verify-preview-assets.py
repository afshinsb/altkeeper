"""Verify every expected preview artifact against its accompanying checksum."""

import hashlib
import re
import sys
from pathlib import Path

SUFFIXES = (
    "Windows-x64.exe", "Windows-x64.zip",
    "Linux-x64.tar.gz", "Linux-ARM64.tar.gz",
    "macOS-Apple-Silicon-CLI.tar.gz", "macOS-Apple-Silicon-App.zip",
    "macOS-Intel-CLI.tar.gz", "macOS-Intel-App.zip",
)
CHECKSUM_LINE = re.compile(r"([0-9a-fA-F]{64}) [ *](.+)")


def read_checksums(path):
    entries = {}
    for line in path.read_text(encoding="ascii").splitlines():
        match = CHECKSUM_LINE.fullmatch(line)
        if match is None:
            raise ValueError(f"Invalid checksum format in {path.name}.")
        digest, name = match.groups()
        if name in entries:
            raise ValueError(f"Duplicate checksum entry in {path.name}.")
        entries[name] = digest.lower()
    return entries


def verify(tag, directory):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-plus\.[1-9][0-9]*", tag):
        raise ValueError("Expected a fork preview tag.")
    expected = {f"AltKeeper-{tag}-{suffix}" for suffix in SUFFIXES}
    checksums = {f"{name}.sha256" for name in expected}
    files = {p.name for p in directory.iterdir() if p.name != "SHA256SUMS"}
    if files != expected | checksums:
        raise ValueError("The release directory does not contain exactly the expected assets.")
    verified = {}
    for name in sorted(expected):
        entry = directory / name
        with entry.open("rb") as binary:
            actual = hashlib.file_digest(binary, "sha256").hexdigest()
        if read_checksums(directory / f"{name}.sha256") != {name: actual}:
            raise ValueError(f"Checksum failed for {name}.")
        verified[name] = actual
    manifest = directory / "SHA256SUMS"
    if manifest.exists():
        if read_checksums(manifest) != verified:
            raise ValueError("SHA256SUMS does not match the verified assets.")
    else:
        content = "".join(f"{digest}  {name}\n" for name, digest in verified.items())
        manifest.write_text(content, encoding="ascii", newline="\n")
    print(f"Verified {len(expected)} artifacts and their SHA-256 checksums.")


if __name__ == "__main__":
    verify(sys.argv[1], Path(sys.argv[2]))
