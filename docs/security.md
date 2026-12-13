# Security

## Network and credentials

Keep AltServer (TCP 49500) and the dashboard (TCP 8787) on trusted networks. A UDID chooses the target device and is not client authentication. An authorized pairing authenticates the phone to AltKeeper before any device operation. Do not forward the AltServer or Local Anisette port from the internet. Keep Local Anisette on loopback. For dashboard access across an untrusted connection, use a protected tunnel or HTTPS on a private network.

AltStore Classic handles Apple sign-in for regular refreshes. AltKeeper's independent renewal and dashboard signing features are separate. If you choose to save an Apple ID password for those features, the inherited `account.json` stores it in clear text. Protect the data directory and leave credential storage off if you only use AltServer.

## Files and diagnostics

Keep pairing records, device registries, provisioning profiles, signing material, logs, account files, and `.env` out of source control and shared storage. Treat the routing registry as private because it contains device identifiers. The dashboard PIN does not protect AltServer or Local Anisette. Keep backups access-restricted and retain both the root and all per-device directories.

Device-operation logs record routing outcomes rather than raw UDIDs, pairing records, or provisioning payloads. GrandSlam's optional diagnostics are limited to transport status and timing. Review any local logs before sharing them. They can include private network or operational details.

Report security issues through a private channel as described in [SECURITY.md](../SECURITY.md). Use synthetic identifiers and share only the minimum information needed to diagnose an issue.
