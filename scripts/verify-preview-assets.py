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


def verify(tag, directory):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-plus\.[1-9][0-9]*", tag):
        raise ValueError("Expected a fork preview tag.")
    expected = {f"AltKeeper-{tag}-{suffix}" for suffix in SUFFIXES}
    checksums = {f"{name}.sha256" for name in expected}
    files = {p.name for p in directory.iterdir() if p.name != "SHA256SUMS"}
    if files != expected | checksums:
        raise ValueError("The release directory does not contain exactly the expected assets.")
    lines = []
    for name in sorted(expected):
        entry = directory / name
        with entry.open("rb") as binary:
            actual = hashlib.file_digest(binary, "sha256").hexdigest()
        checksum = (directory / f"{name}.sha256").read_text().split()
        if checksum != [actual, name]:
            raise ValueError(f"Checksum failed for {name}.")
        lines.append(f"{actual}  {name}\n")
    manifest = directory / "SHA256SUMS"
    content = "".join(lines)
    if manifest.exists() and manifest.read_text() != content:
        raise ValueError("SHA256SUMS does not match the verified assets.")
    manifest.write_text(content)
    print(f"Verified {len(expected)} artifacts and their SHA-256 checksums.")


if __name__ == "__main__":
    verify(sys.argv[1], Path(sys.argv[2]))
