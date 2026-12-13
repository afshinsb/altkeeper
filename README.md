# AltKeeper Multi-Device

**One AltServer. Multiple iPhones. Zero manual switching.**

Run one AltStore Classic server for multiple paired iPhones. Add and pair each phone once, then open AltStore on either phone and tap **Refresh All**.

## What this fork adds

Upstream AltKeeper offers separate dashboard profiles and uses the selected profile for AltServer requests. This fork matches the device identifier (UDID) in each AltStore request to a profile learned from an authenticated pairing. Dashboard selection still controls dashboard actions.

One Bonjour advertisement serves all enrolled phones. Different phones can refresh concurrently, and operations on the same phone are serialized. AltKeeper rejects missing, unknown, and conflicting identifiers before sending anything to a phone. AltStore handles Apple sign-in, so normal refreshes require no Apple ID password on the server.

## Install on Linux with Docker

Check the [0.6.0-plus.1 experimental preview release page](https://github.com/afshinsb/altkeeper/releases/tag/v0.6.0-plus.1) for availability, native builds, and the Docker image for Linux x64 and ARM64. For a fresh Docker installation, start from the matching source checkout and use the included Compose example.

```sh
sudo install -d -m 700 -o "$(id -u)" -g "$(id -g)" /var/lib/altkeeper
umask 077
touch /var/lib/altkeeper/.env
chmod 600 /var/lib/altkeeper/.env
cp examples/docker-compose.yml /var/lib/altkeeper/compose.yaml
cd /var/lib/altkeeper
```

Put `ALTKEEPER_IMAGE=ghcr.io/afshinsb/altkeeper:0.6.0-plus.1`, `ALTKEEPER_DATA_DIR=/var/lib/altkeeper`, and a strong `ALTKEEPER_WEB_PIN` in `.env`, then run `docker compose up -d`. To build from source, use `docker build -t altkeeper:0.6.0-plus.1 .` and set `ALTKEEPER_IMAGE=altkeeper:0.6.0-plus.1` instead. For upgrades, preserve the existing data directory and PIN. The example uses Linux host networking so AltStore can discover the server over Bonjour.

Open the dashboard on the server's LAN address, TCP 8787. The stock AltServer port is TCP 49500. Keep both ports on a trusted network. The web dashboard uses HTTP, and the AltServer protocol has no client authentication. Local Anisette defaults to loopback on TCP 8788.

## Pair and refresh

1. Use the default profile for the first iPhone. Choose **Add Device** for each additional phone.
2. Select the new profile in the dashboard and pair its iPhone over USB. For a headless installation, pair on a trusted computer and transfer the file directly into that profile's directory over SSH. See [the pairing guide](docs/multi-device.md).
3. Put the phone on the same Wi-Fi network. AltKeeper discovers and enrolls each paired phone automatically. Keep the phone reachable for the first enrollment.
4. Open AltStore Classic and tap **Refresh All**. Each phone can do this independently.

## Status and limitations

- The automated Linux suite covers routing, enrollment, pairing isolation, concurrent requests, single-device behavior, and Anisette. Run `cargo test --locked` to check your build.
- The earlier deployment verified that both physical phones could be reached through their own pairing records. A near-simultaneous two-phone **Refresh All** acceptance test on this public branch remains unverified.
- See the [experimental preview guide](docs/experimental-preview.md) for native installation and checksum verification. The release page links the platform and Docker validation runs.
- The dashboard still manages device-specific accounts and optional independent renewals. An independent renewal requires the relevant Apple account. Normal AltServer refresh uses the account on the phone.
- This project uses private Apple protocols. iOS and AltStore changes can affect discovery, pairing, or provisioning. See [troubleshooting and rollback](docs/multi-device.md) and the [security guide](docs/security.md).

## Upstream and license

Independent fork of [AltKeeper by Bartolomeo Russo](https://github.com/BartolomeoRusso9/altkeeper), based on v0.6.0. This fork is unaffiliated with Apple, AltStore, and the upstream project. The upstream [MIT license](LICENSE), copyright notices, and [third-party terms](THIRD-PARTY-NOTICES.md) apply as described in those files.
