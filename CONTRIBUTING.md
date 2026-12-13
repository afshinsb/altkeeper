# Contributing

Use the fork's feature branch as the starting point and keep changes small. Run `cargo test --locked` before submitting. For Linux packaging, also run `docker build -t altkeeper:latest .`. Builds for this fork read the native updater release repository only when the build-time `ALTKEEPER_RELEASE_REPOSITORY` is explicitly set.

Use synthetic UDIDs and fake pairing fixtures. Never attach pairing files, Apple credentials, certificates, PINs, state directories, or raw device logs. Check the diff and run a local secret scanner such as Gitleaks against the working tree and all new commits. Use redacted scanner output.

For routing changes, cover missing and unknown identifiers, conflicts, and the installation connection's pinned target. Include same-phone serialization and separate-phone concurrency checks. Report hardware tests separately and describe exactly what was exercised. Changes to third-party sources must preserve the upstream notices and license terms.
