package com.openring.bridge

import java.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Cryptographic primitives for the Buddy bridge. No network or command execution lives here. */
object BridgeProtocol {
    const val VERSION = 1
    const val MAX_BODY_BYTES = 16 * 1024
    const val CLOCK_SKEW_MS = 30_000L
    private const val HMAC = "HmacSHA256"
    private val random = SecureRandom()

    val readOnlyCommands = setOf("phone.status")

    fun randomBytes(size: Int = 32): ByteArray = ByteArray(size).also(random::nextBytes)

    fun base64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decodeBase64Url(value: String): ByteArray = Base64.getUrlDecoder().decode(value)

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") {
            "%02x".format(it.toInt() and 0xff)
        }

    /** RFC 5869 HKDF-SHA256, matching Node's crypto.hkdfSync parameters. */
    fun deriveSessionKey(secret: ByteArray, clientNonce: ByteArray, serverNonce: ByteArray): ByteArray {
        require(secret.size == 32 && clientNonce.size == 32 && serverNonce.size == 32)
        val salt = clientNonce + serverNonce
        val prk = hmacSha256(salt, secret)
        return hmacSha256(prk, "openring-buddy-bridge-v1\u0001".toByteArray(Charsets.UTF_8))
    }

    fun hmacSha256(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC)
        mac.init(SecretKeySpec(key, HMAC))
        return mac.doFinal(message)
    }

    fun pairingProof(secret: ByteArray, clientId: String, clientNonce: ByteArray): String {
        require(secret.size == 32 && clientNonce.size == 32)
        val message = "pair-v1\n$clientId\n${base64Url(clientNonce)}"
        return base64Url(hmacSha256(secret, message.toByteArray(Charsets.UTF_8)))
    }

    fun serverProof(key: ByteArray, clientId: String, clientNonce: ByteArray, serverNonce: ByteArray): String {
        require(key.size == 32 && clientNonce.size == 32 && serverNonce.size == 32)
        val message = "server-v1\n$clientId\n${base64Url(clientNonce)}\n${base64Url(serverNonce)}"
        return base64Url(hmacSha256(key, message.toByteArray(Charsets.UTF_8)))
    }

    fun canonicalRequest(method: String, path: String, timestamp: Long, nonce: String, body: ByteArray): ByteArray {
        require(body.size <= MAX_BODY_BYTES)
        val canonical = "v1\n${method.uppercase()}\n$path\n$timestamp\n$nonce\n${sha256Hex(body)}"
        return canonical.toByteArray(Charsets.UTF_8)
    }

    fun signRequest(key: ByteArray, method: String, path: String, timestamp: Long, nonce: String, body: ByteArray): String =
        base64Url(hmacSha256(key, canonicalRequest(method, path, timestamp, nonce, body)))

    fun verifyPairingProof(secret: ByteArray, clientId: String, clientNonce: ByteArray, proof: String): Boolean =
        runCatching { constantTimeEquals(decodeBase64Url(pairingProof(secret, clientId, clientNonce)), decodeBase64Url(proof)) }
            .getOrDefault(false)

    fun verifyServerProof(key: ByteArray, clientId: String, clientNonce: ByteArray, serverNonce: ByteArray, proof: String): Boolean =
        runCatching { constantTimeEquals(decodeBase64Url(serverProof(key, clientId, clientNonce, serverNonce)), decodeBase64Url(proof)) }
            .getOrDefault(false)

    fun constantTimeEquals(left: ByteArray, right: ByteArray): Boolean =
        MessageDigest.isEqual(left, right)
}
