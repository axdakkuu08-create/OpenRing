package com.openring.bridge

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.util.UUID

/** Stores only the paired session key and pin; the one-time pairing secret is never persisted. */
class BridgeCredentialStore(context: Context) {
    private val prefs = EncryptedSharedPreferences.create(
        context.applicationContext,
        FILE_NAME,
        MasterKey.Builder(context.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )

    fun clientId(): String {
        val existing = prefs.getString(KEY_CLIENT_ID, null)
        if (!existing.isNullOrBlank()) return existing
        return UUID.randomUUID().toString().also {
            prefs.edit().putString(KEY_CLIENT_ID, it).apply()
        }
    }

    fun saveSession(clientId: String, sessionKey: String, pin: String) {
        prefs.edit()
            .putString(KEY_CLIENT_ID, clientId)
            .putString(KEY_SESSION_KEY, sessionKey)
            .putString(KEY_PIN, pin)
            .apply()
    }

    fun sessionKey(): String? = prefs.getString(KEY_SESSION_KEY, null)
    fun pin(): String? = prefs.getString(KEY_PIN, null)
    fun isPaired(): Boolean = !sessionKey().isNullOrBlank() && !pin().isNullOrBlank()

    fun clearSession() {
        prefs.edit().remove(KEY_SESSION_KEY).remove(KEY_PIN).apply()
    }

    companion object {
        private const val FILE_NAME = "openring_buddy_bridge_secure"
        private const val KEY_CLIENT_ID = "client_id"
        private const val KEY_SESSION_KEY = "session_key"
        private const val KEY_PIN = "server_spki_pin"
    }
}
