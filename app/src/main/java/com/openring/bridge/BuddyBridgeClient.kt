package com.openring.bridge

import android.content.Context
import okhttp3.ConnectionSpec
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Pinned loopback TLS client. It has no arbitrary URL or arbitrary command interface. */
object BuddyBridgeClient {
    private const val HOST = "127.0.0.1"
    private const val BASE_URL = "https://$HOST:8765"
    private const val PAIR_PATH = "/v1/pair"
    private const val POLL_PATH = "/v1/poll"
    private const val RESULT_PATH = "/v1/result"
    private const val REVOKE_PATH = "/v1/revoke"
    private val jsonType = "application/json; charset=utf-8".toMediaType()

    suspend fun pair(context: Context, pinText: String, secretText: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val pin = pinText.trim()
            val secret = BridgeProtocol.decodeBase64Url(secretText.trim())
            try {
                require(secret.size == 32) { "Pairing secret must be 32 bytes (base64url)." }
                val pinBytes = BridgeProtocol.decodeBase64Url(pin)
                require(pinBytes.size == 32) { "Certificate pin must be 32 bytes (base64url)." }

                val store = BridgeCredentialStore(context)
                val clientId = store.clientId()
                val clientNonce = BridgeProtocol.randomBytes(32)
                val proof = BridgeProtocol.pairingProof(secret, clientId, clientNonce)
                val body = JSONObject()
                    .put("clientId", clientId)
                    .put("clientNonce", BridgeProtocol.base64Url(clientNonce))
                    .put("proof", proof)
                    .toString()
                    .toByteArray(Charsets.UTF_8)
                val response = execute(buildClient(pin).newCall(
                    Request.Builder()
                        .url(BASE_URL + PAIR_PATH)
                        .post(body.toRequestBody(jsonType))
                        .header("Content-Type", "application/json")
                        .build()
                ).execute())
                val serverNonce = BridgeProtocol.decodeBase64Url(response.getString("serverNonce"))
                require(serverNonce.size == 32) { "Invalid server nonce." }
                val sessionKey = BridgeProtocol.deriveSessionKey(secret, clientNonce, serverNonce)
                try {
                    require(BridgeProtocol.verifyServerProof(
                        sessionKey, clientId, clientNonce, serverNonce, response.getString("serverProof")
                    )) { "Buddy server proof did not verify." }
                    store.saveSession(clientId, BridgeProtocol.base64Url(sessionKey), pin)
                } finally {
                    sessionKey.fill(0)
                }
            } finally {
                secret.fill(0)
            }
        }
    }

    suspend fun pollOnce(context: Context): Result<String?> = withContext(Dispatchers.IO) {
        runCatching {
            val store = BridgeCredentialStore(context)
            val response = authenticatedPost(store, POLL_PATH, "{}".toByteArray(Charsets.UTF_8))
            if (response.isNull("command") || response.optString("command").isBlank()) return@runCatching null
            val commandId = response.getString("commandId")
            val command = response.getString("command")
            require(command == "phone.status") { "Buddy sent a command that this build does not allow." }
            val result = PhoneStatusProvider.read(context)
            val resultBody = JSONObject()
                .put("commandId", commandId)
                .put("result", result)
                .toString()
                .toByteArray(Charsets.UTF_8)
            authenticatedPost(store, RESULT_PATH, resultBody)
            "Executed read-only phone.status and returned minimal device status."
        }
    }

    suspend fun revoke(context: Context): Result<Unit> = withContext(Dispatchers.IO) {
        val store = BridgeCredentialStore(context)
        val result = runCatching {
            authenticatedPost(store, REVOKE_PATH, "{}".toByteArray(Charsets.UTF_8))
        }
        store.clearSession()
        result.map { Unit }
    }

    private fun authenticatedPost(
        store: BridgeCredentialStore,
        path: String,
        body: ByteArray,
    ): JSONObject {
        val key = BridgeProtocol.decodeBase64Url(requireNotNull(store.sessionKey()) { "Not paired." })
        val pin = requireNotNull(store.pin()) { "Missing certificate pin." }
        val clientId = store.clientId()
        val timestamp = System.currentTimeMillis()
        val nonce = BridgeProtocol.base64Url(BridgeProtocol.randomBytes(24))
        val signature = try {
            BridgeProtocol.signRequest(key, "POST", path, timestamp, nonce, body)
        } finally {
            key.fill(0)
        }
        val request = Request.Builder()
            .url(BASE_URL + path)
            .post(body.toRequestBody(jsonType))
            .header("Content-Type", "application/json")
            .header("X-OpenRing-Client", clientId)
            .header("X-OpenRing-Timestamp", timestamp.toString())
            .header("X-OpenRing-Nonce", nonce)
            .header("X-OpenRing-Signature", signature)
            .build()
        return execute(buildClient(pin).newCall(request).execute())
    }

    private fun buildClient(pin: String): OkHttpClient {
        val expectedPin = BridgeProtocol.decodeBase64Url(pin)
        require(expectedPin.size == 32) { "Invalid pin." }
        val trustManager = object : X509TrustManager {
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                throw CertificateException("Client certificates are not used by this bridge.")
            }
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull() ?: throw CertificateException("Missing server certificate.")
                leaf.checkValidity()
                val actualPin = MessageDigest.getInstance("SHA-256").digest(leaf.publicKey.encoded)
                if (!MessageDigest.isEqual(expectedPin, actualPin)) {
                    throw CertificateException("Buddy server certificate pin mismatch.")
                }
            }
        }
        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(null, arrayOf(trustManager), null)
        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.SECONDS)
            .writeTimeout(5, TimeUnit.SECONDS)
            .callTimeout(8, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }

    private fun execute(call: okhttp3.Response): JSONObject {
        call.use { response ->
            val text = response.body?.string().orEmpty()
            val json = runCatching { JSONObject(text) }.getOrElse { JSONObject() }
            if (!response.isSuccessful) {
                throw IllegalStateException(json.optString("error", "Buddy bridge HTTP ${response.code}"))
            }
            return json
        }
    }
}
