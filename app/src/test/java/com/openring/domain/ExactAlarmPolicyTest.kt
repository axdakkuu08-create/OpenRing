package com.openring.domain

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ExactAlarmPolicyTest {
    @Test fun preAndroid12DoesNotRequireSpecialAccess() {
        assertTrue(ExactAlarmPolicy.canUseExactAlarm(30, false))
    }

    @Test fun android12RequiresGrantedAccess() {
        assertFalse(ExactAlarmPolicy.canUseExactAlarm(31, false))
        assertTrue(ExactAlarmPolicy.canUseExactAlarm(31, true))
    }

    @Test fun newerAndroidRequiresGrantedAccess() {
        assertFalse(ExactAlarmPolicy.canUseExactAlarm(36, false))
        assertTrue(ExactAlarmPolicy.canUseExactAlarm(36, true))
    }
}
