package com.openring.domain

/** Centralized policy for Android's exact-alarm special access. */
internal object ExactAlarmPolicy {
    fun canUseExactAlarm(sdkInt: Int, canScheduleExactAlarms: Boolean): Boolean =
        sdkInt < 31 || canScheduleExactAlarms
}
