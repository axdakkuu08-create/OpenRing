package com.openring.bridge

import android.content.Context
import android.os.Build
import com.openring.core.OpenRingAccessibilityService
import org.json.JSONObject

/** Minimal, read-only phone metadata for the first bridge command. No screen or account data. */
object PhoneStatusProvider {
    fun read(context: Context): JSONObject = JSONObject()
        .put("manufacturer", Build.MANUFACTURER.take(48))
        .put("model", Build.MODEL.take(64))
        .put("androidApi", Build.VERSION.SDK_INT)
        .put("openRingVersion", runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty().take(32)
        }.getOrDefault("unknown"))
        .put("accessibilityConnected", OpenRingAccessibilityService.isEnabled())
}
