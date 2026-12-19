#!/usr/bin/env python3
"""Dependency-free static regression checks for the OpenRing hardening baseline."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
checks = {
    "cleartext disabled": ('app/src/main/AndroidManifest.xml', 'android:usesCleartextTraffic="false"'),
    "backup disabled": ('app/src/main/AndroidManifest.xml', 'android:allowBackup="false"'),
    "confirmation default": ('app/src/main/java/com/openring/settings/AgentGovernanceStore.kt', 'getString(KEY_AUTOMATION_MODE, MODE_CONFIRM)'),
    "clipboard restoration uses finally": ('app/src/main/java/com/openring/core/ActionExecutor.kt', 'finally {'),
    "empty clipboard cleared": ('app/src/main/java/com/openring/core/ActionExecutor.kt', 'clipboard.clearPrimaryClip()'),
    "wss-only relay URL": ('app/src/main/java/com/openring/settings/OpenRingCloudRelayPrefs.kt', 'startsWith("wss://"'),
    "relay UI validates TLS URL": ('app/src/main/java/com/openring/ui/screens/CloudRelayScreen.kt', 'Use a secure wss:// URL.'),
    "legacy unauthenticated relay blocked": ('app/src/main/java/com/openring/core/OpenRingCloudRelayService.kt', 'authenticated pairing is not implemented'),
    "release signing required": ('app/build.gradle.kts', 'Release signing is required.'),
    "scheduled sensitive actions denied by default": ('app/src/main/java/com/openring/domain/ScriptExecutor.kt', 'onSensitiveToolConfirm = { _, _ -> false }'),
    "unknown tools require confirmation": ('app/src/main/java/com/openring/agent/ToolRiskClassifier.kt', 'return name !in READ_ONLY_TOOLS'),
    "Android bridge has read-only command allowlist": ('app/src/main/java/com/openring/bridge/BridgeProtocol.kt', 'val readOnlyCommands = setOf('),
    "Buddy bridge enforces nonce replay checks": ('bridge/src/protocol.mjs', 'replayCache.has(request.nonce)'),
    "Buddy bridge allowlist excludes shell execution": ('bridge/src/protocol.mjs', "'phone.status'"),
    "Buddy TLS server binds loopback only": ('bridge/src/server.mjs', "const HOST = '127.0.0.1'"),
    "Buddy TLS server requires explicit pairing start": ('bridge/src/server.mjs', "process.argv.includes('--pair')"),
    "Buddy TLS server requires TLS 1.2 minimum": ('bridge/src/server-core.mjs', "minVersion: 'TLSv1.2'"),
    "Android client pins server SPKI": ('app/src/main/java/com/openring/bridge/BuddyBridgeClient.kt', 'Buddy server certificate pin mismatch.'),
    "Android session uses encrypted preferences": ('app/src/main/java/com/openring/bridge/BridgeCredentialStore.kt', 'EncryptedSharedPreferences.create('),
    "Android bridge has explicit listener toggle": ('app/src/main/java/com/openring/ui/screens/BuddyBridgeScreen.kt', 'Start phone listener'),
    "Android listener pauses in background": ('app/src/main/java/com/openring/ui/screens/BuddyBridgeScreen.kt', 'Lifecycle.Event.ON_STOP'),
    "Buddy controller token is protected": ('bridge/src/server.mjs', "chmod(controllerTokenPath, 0o600)"),
    "Android phone status exposes no arbitrary action": ('app/src/main/java/com/openring/bridge/BuddyBridgeClient.kt', 'require(command == "phone.status")'),
}
failed = []
for label, (rel, needle) in checks.items():
    ok = needle in (root / rel).read_text()
    print(("PASS" if ok else "FAIL") + " - " + label)
    if not ok:
        failed.append(label)
if failed:
    raise SystemExit("Failed checks: " + ", ".join(failed))
print(f"All {len(checks)} static checks passed.")
