# AltKeeper Multi-Device 0.6.0-plus.1 — Experimental Preview

This is an independent preview based on upstream AltKeeper v0.6.0. One AltServer automatically routes requests by UDID to separately paired iPhones. Both phones can request refreshes independently, and each phone's operations are serialized. Normal AltStore Classic refreshes keep Apple sign-in on the iPhone. Server-side Apple ID password storage is only relevant to optional workflows such as independent renewal.

## Install

- **Windows x64:** extract the Windows ZIP and run `AltKeeper.exe`, or use the standalone EXE. Install Apple Devices or the upstream-compatible iTunes components for USB pairing.
- **macOS:** choose the Apple Silicon or Intel archive. The App ZIP includes an ad-hoc signed, non-notarized `AltKeeper.app`. Check the checksum before opening. The CLI archive also contains the `AltKeeper` executable.
- **Linux:** extract the x64 or ARM64 archive and run the `AltKeeper` executable. For Docker on either architecture, use `ghcr.io/afshinsb/altkeeper:0.6.0-plus.1` and the [Compose instructions](../README.md#install-on-linux-with-docker).

Run `sha256sum -c SHA256SUMS` in a directory containing all the downloaded assets, or compare an individual download to its accompanying `.sha256` file. On macOS, `shasum -a 256` prints the SHA-256 of an individual file. On Windows, use `Get-FileHash -Algorithm SHA256`.

Add and pair each iPhone once. Ensure both are on home Wi-Fi, then use **Refresh All** in AltStore Classic without changing the dashboard selection. Use the dashboard selection for account management and other dashboard actions.

## Validation and limitations

The automated protocol tests cover authenticated device enrollment with test fixtures, distinct pairings, concurrent requests to different profiles, same-profile serialization, and rejection of unknown or conflicting UDIDs. Those tests exercise routing without physical phones. Physical simultaneous two-iPhone **Refresh All** acceptance testing is still pending.

The publication gates require native builds and tests for Windows x64, macOS Intel and Apple Silicon, and Linux x64 and ARM64. Docker images must pass isolated startup on both Linux architectures. See the release notes for the completed validation runs.

The preview relies on private Apple protocols and behavior can change with iOS or AltStore updates. Keep AltServer and the dashboard on a trusted LAN and Local Anisette on loopback. The AltServer protocol has no client authentication. Back up the protected data directory before upgrading. See [security guidance](security.md) and [recovery and rollback](multi-device.md).
