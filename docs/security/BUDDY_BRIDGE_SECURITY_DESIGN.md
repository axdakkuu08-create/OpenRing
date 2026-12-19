# OpenRing ↔ Buddy authenticated local bridge

## Trust boundary and direction

- Buddy is the controller and OpenRing on Android is the constrained executor.
- The server binds exclusively to `127.0.0.1`; it is not exposed to the LAN or internet.
- Android initiates pairing and then polls only while the user explicitly enables the listener and the app is foregrounded.
- The legacy unauthenticated OpenRing Cloud Relay remains disabled and is not used by this bridge.

## TLS identity and pairing

- Buddy creates a persistent self-signed P-256 TLS identity with `localhost` and `127.0.0.1` SANs.
- TLS private key and certificate are stored together in `~/.openring-buddy-bridge/tls-identity.json`, mode `0600`; the directory is mode `0700`.
- Starting `node bridge/src/server.mjs --pair` opens a three-minute pairing window and generates a one-time 256-bit secret in memory.
- Buddy prints the SPKI SHA-256 pin and one-time secret. The user manually enters both in OpenRing; no clipboard, QR upload, third-party service, or external network is involved.
- Pairing proofs are HMAC-SHA-256 over the client ID and fresh client nonce. The server returns a fresh nonce and a server proof.
- Both sides derive the session key using HKDF-SHA-256. OpenRing verifies the server proof before saving the session.
- Pairing permits one client, expires after three minutes, and allows at most five invalid attempts.
- OpenRing validates certificate validity, exact SPKI pin, and the URL hostname/IP SAN. TLS is at least 1.2.
- The one-time secret is never persisted. The session key and pin are stored in AndroidX encrypted preferences backed by Android Keystore.

## Authenticated command flow

1. Buddy CLI authenticates to the loopback server using a separate 256-bit controller token stored in a mode-`0600` file.
2. Buddy may submit only commands in the explicit read-only allowlist.
3. OpenRing sends authenticated polls with protocol version, request ID context, timestamp, random nonce, body digest, and HMAC-SHA-256.
4. Buddy rejects stale timestamps, replayed nonces, invalid MACs, unknown clients, malformed schemas, oversized bodies, and commands outside the allowlist.
5. OpenRing executes the typed command locally and posts the result using the same authenticated request format.
6. Buddy CLI retrieves the completed result.

## Current command scope

Only `phone.status` is implemented. It returns manufacturer, model, Android API level, OpenRing version, and whether the OpenRing AccessibilityService is connected. It does not return screen contents, notifications, contacts, accounts, clipboard data, microphone data, screenshots, or app lists.

No shell, arbitrary JavaScript, arbitrary URL fetch, tap, swipe, typing, app launch, package installation, permission grant, settings mutation, message send, purchase, deletion, or account action is exposed. State-changing commands require a separately designed Android-side approval flow and are not part of this milestone.

## Revocation and failure behavior

- OpenRing's Revoke action sends an authenticated revocation and clears local session credentials.
- Stopping Buddy destroys in-memory sessions. Restarting Buddy requires a new pairing secret.
- TLS pin mismatch, hostname mismatch, invalid server proof, failed HMAC, replay, timeout, unknown command, malformed schema, or lost session fails closed.
- Polling stops when the Buddy Bridge screen is left or the app goes to the background.
- Accessibility permission remains user-controlled in Android Settings; the bridge cannot enable it.

## Implementation and verification status

Implemented in the isolated hardening branch:
- Buddy HTTPS server and CLI controller.
- Android pinned TLS client, user-initiated pairing screen, encrypted session storage, and foreground-only phone listener.
- Shared cross-language cryptographic test vectors.
- Node integration tests exercise server startup, pairing, Buddy CLI submission, a simulated Android-client poll/result exchange, replay rejection, and command allowlist enforcement.
- A Kotlin JUnit test contains the same deterministic cryptographic vectors, but has not yet been executed.

Not yet verified:
- Android Kotlin compilation and Gradle tests (Buddy's JDK currently fails during JVM initialization with an executable-memory-page error).
- The actual Android client against the live server.
- Physical iQOO Z10x install/runtime testing.
- Accessibility execution beyond the read-only `phone.status` command.

The bridge is not ready for installation until Android compilation and device tests pass. The legacy relay remains blocked.
