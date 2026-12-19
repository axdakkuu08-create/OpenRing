package com.openring.settings

import android.content.Context

/**
 * Local WebSocket relay URL and on/off state for [com.openring.core.OpenRingCloudRelayService].
 */
object OpenRingCloudRelayPrefs {

    private const val PREFS = "openring_cloud_relay"
    private const val KEY_URL = "relay_ws_url"
    private const val KEY_ENABLED = "relay_enabled"
    private const val DEFAULT_URL = ""

    fun getRelayUrl(context: Context): String {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_URL, DEFAULT_URL) ?: DEFAULT_URL
    }

    fun setRelayUrl(context: Context, url: String) {
        require(isSecureRelayUrl(url)) { "Relay requires wss:// with TLS" }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_URL, url.trim())
            .apply()
    }

    fun isSecureRelayUrl(url: String): Boolean =
        url.trim().startsWith("wss://", ignoreCase = true)

    fun isRelayEnabled(context: Context): Boolean {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_ENABLED, false)
    }

    fun setRelayEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_ENABLED, enabled)
            .apply()
    }
}
