# Buddy Bridge local test runbook

## Requirements

- Buddy and OpenRing running on the same Android device.
- Node.js 20+ (Buddy currently has Node 24).
- The isolated hardening branch; do not use the upstream unmodified relay.

## Start the local server

From the OpenRing repository root in Buddy:

```sh
npm --prefix bridge ci
node bridge/src/server.mjs --pair
```

The server binds to `127.0.0.1:8765`. It creates a private TLS identity and a controller token under `~/.openring-buddy-bridge/`, then prints a certificate SPKI pin and one-time pairing secret. Both values are sensitive. Do not post or share them. The pairing window lasts three minutes.

## Pair in OpenRing

1. Open OpenRing → Settings → Buddy Bridge.
2. Manually enter the certificate pin and one-time secret printed in Buddy.
3. Tap **Pair with Buddy**.
4. After pairing succeeds, tap **Start phone listener**. Polling runs only while this screen is foregrounded.

## Send the read-only test command

In a second Buddy terminal session, from the repository root:

```sh
node bridge/src/cli.mjs phone.status
```

The command waits for OpenRing to poll, execute the local read-only status provider, and return the result. The result contains basic device metadata and AccessibilityService connection status only.

## Stop or revoke

- Tap **Stop phone listener** to stop polling.
- Tap **Revoke pairing** to invalidate the server session and clear local encrypted credentials.
- Press Ctrl+C in Buddy to stop the server; server sessions are memory-only and are destroyed on shutdown.

## Limitations

- No remote taps, typing, app launches, shell, or other state-changing actions are implemented.
- The listener is not a background service; keep the Buddy Bridge screen open while testing.
- Do not install an APK from this branch until Kotlin compilation, signing verification, and physical-device testing have passed.
