package com.openring.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BridgeProtocolTest {
    private fun bytes(start: Int) = ByteArray(32) { (start + it).toByte() }

    @Test fun hkdfPairingAndRequestMacMatchBuddyNodeVectors() {
        val secret = bytes(0)
        val clientNonce = bytes(32)
        val serverNonce = bytes(64)
        val clientId = "test-client-01"
        val key = BridgeProtocol.deriveSessionKey(secret, clientNonce, serverNonce)
        assertEquals("49824f37dd7874c96afbfac48c2aac784d2f615ba4297d62f775f053bb3d57af", key.joinToString("") { "%02x".format(it.toInt() and 0xff) })
        assertEquals("W5UYdbwKuDiPdQFHbKrAhRwAI6vKHsesE-hHPUtcSmU", BridgeProtocol.pairingProof(secret, clientId, clientNonce))
        assertEquals("4_hHQNnvrKQu1oQGMU04NoDaM6EmupIxifXRmAoJzVg", BridgeProtocol.serverProof(key, clientId, clientNonce, serverNonce))
        val body = "{\"command\":\"phone.status\"}".toByteArray(Charsets.UTF_8)
        assertEquals(
            "vU1UuFQOVYS2fKlNNlGukh-mWB4TYDIopPUldIrLPnE",
            BridgeProtocol.signRequest(key, "POST", "/v1/command", 1700000000000L, "nonce-value-1234567890", body)
        )
        assertTrue(BridgeProtocol.verifyServerProof(key, clientId, clientNonce, serverNonce, BridgeProtocol.serverProof(key, clientId, clientNonce, serverNonce)))
    }
}
