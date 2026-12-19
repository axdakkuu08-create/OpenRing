# Reproducible build and APK signing

## Signing policy

- Never commit a keystore or signing password.
- Release builds require these environment variables: `OPENRING_KEYSTORE_PATH`, `OPENRING_KEYSTORE_PASSWORD`, `OPENRING_KEY_ALIAS`, and `OPENRING_KEY_PASSWORD`.
- The Gradle release tasks fail closed if any signing value is missing. Debug builds do not require signing secrets.
- Keep the release keystore offline and back it up securely. Do not upload it to Buddy, GitHub, or a build artifact.
- A debug-signed APK is for testing only; it is not a production release identity.

## Reproducibility requirements before a release

1. Build from a clean commit in a pinned Linux/Android SDK image with JDK 17 and the checked-in Gradle Wrapper.
2. Pin GitHub Actions to immutable commit SHAs and pin SDK/build-tools versions.
3. Enable Gradle dependency locking and generate/commit dependency verification metadata after reviewing artifact checksums/signatures.
4. Build twice from clean environments and compare unsigned APK payloads; document any nondeterministic ZIP metadata.
5. Sign only the verified release artifact in a separate protected signing job; verify with `apksigner verify --verbose --print-certs` and record SHA-256.
6. Publish provenance (source commit, workflow run, toolchain versions, dependency locks, artifact hash, signer certificate fingerprint).

## Buddy bridge runtime dependency

- The isolated `bridge/` Node package pins `selfsigned` exactly and commits its npm lockfile.
- Install with `npm --prefix bridge ci`; test with `cd bridge && npm test`.
- The current lockfile audit reported zero known vulnerabilities.
- Runtime TLS identity and controller-token files are created under `~/.openring-buddy-bridge/` with restrictive permissions and are not repository files. Never commit or upload that directory.

## Current limitation

Buddy's Android-hosted shell currently cannot start the JVM (`Failed to mark memory page as executable`). Therefore Gradle compilation, dependency locking, APK generation, and `apksigner` verification cannot be completed in this environment. Do not claim the current branch builds or is reproducible until CI or a compatible JDK/Android SDK runner proves it.
