# Multi-device setup and recovery

## Adding a phone

1. Enable Developer Mode on the iPhone if required by your setup. On the dashboard, use the default profile or choose **Add Device** to create a new one. Select that profile for the one-time pairing operation.
2. Connect only the intended iPhone over USB. Unlock it, trust the computer, and use **Pair device over USB**. A Linux container can use this control when it has access to the host's usbmuxd socket. The Compose example shows the optional mount.
3. For a headless server, use the native CLI on a trusted computer. Run `altkeeper pair-usb OUTPUT` with an absolute path to a new private file. Transfer the resulting file directly over authenticated SSH to the profile's `rp-pairing.plist`, restrict it to its owner, and remove the temporary copy.
4. Turn on the phone's Wi-Fi. AltKeeper checks for new or changed pairing files in the background while AltServer is running. Once the phone accepts the existing pairing, AltKeeper reads the identifier through the authenticated device tunnel and enrolls it. Normal refreshes then work with any dashboard profile selected.

The data directory holds the default profile. Additional profiles are under `devices/<profile-id>/`. The profile ID is listed in the root `state/devices.json`. The routing registry at `state/altserver-devices.json` is created automatically and contains private device identifiers. Keep it with the pairings. Administrators can run `altkeeper verify-altserver-devices` from the data directory to verify the current routes using read-only device requests. It is optional for normal setup.

## Routing and enrollment

AltStore sends a UDID on refresh, profile removal, app removal, JIT, and the first app-install message. AltKeeper checks the registered UDID against the actual phone before sending a device operation. The install connection retains that device through the follow-up message, which normally has no UDID. Each profile has its own device-operation lock and detailed AltServer log. Two phones may run operations concurrently. Anisette uses the provider and identity from the root data directory.

An empty or invalid route cannot target a device. An existing route is usable only when the authenticated phone returns the registered UDID. If two profiles are paired to the same phone, the second registration is rejected. A single trusted USB device can bootstrap an unpaired default profile for legacy wired use. Named profiles require their own Remote Pairing record for enrollment.

## Troubleshooting and recovery

- **Server unavailable.** Keep the iPhone and host on a trusted LAN with Bonjour working. Enable Local Network permission for AltStore and keep one AltServer advertisement active. AltStore prefers its saved server, then can choose another discovered server.
- **Device unavailable just after pairing.** Bring the phone online and give discovery time to complete. Check that the file belongs to the intended profile and is readable by AltKeeper. If trust was revoked, pair the phone again. Each phone must have its own pairing file.
- **Anisette or sign-in error.** Check the shared provider. AltStore handles Apple sign-in for refreshes. Keep server-side independent renewal disabled unless you specifically need it and understand its credential storage.
- **Before an upgrade.** Back up the Compose file and entire data directory in protected storage. Retain the current image or executable, and preserve the root `state/altserver-id` to keep the same Bonjour server identity.
- **Rollback to upstream v0.6.0.** Stop the fork, restore the previous image or executable and service configuration, and reuse the protected data directory. Upstream uses the selected dashboard profile for AltServer. Select the matching phone before refreshing. Keep one server active during the transition.

See [security](security.md) and [upstream troubleshooting](en/troubleshooting-and-security.md).
