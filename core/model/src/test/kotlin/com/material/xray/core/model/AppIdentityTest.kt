package com.material.xray.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppIdentityTest {
    @Test
    fun `builds profile aware app keys`() {
        assertEquals(AppIdentity(profileId = 0, packageName = "com.example"), parseAppKey("com.example"))
        assertEquals(AppIdentity(profileId = 10, packageName = "com.example"), parseAppKey("10:com.example"))
        assertEquals("10:com.example", appKey(10, "com.example"))
    }

    @Test
    fun `calculates Android app uid ranges for each profile`() {
        assertEquals(10_000..99_999, appUidRangeForProfile(0))
        assertEquals(1_010_000..1_099_999, appUidRangeForProfile(10))
        assertEquals(1_001_234, uidForProfile(profileId = 10, uid = 1_234))
    }

    @Test
    fun `recognizes application uids across profiles`() {
        assertTrue(isApplicationUid(10_000))
        assertTrue(isApplicationUid(1_010_000))
        assertFalse(isApplicationUid(9_999))
        assertFalse(isApplicationUid(1_009_999))
    }

    @Test
    fun `maps Android 13 SDK sandbox companion UIDs and guards core daemon UIDs`() {
        assertEquals(20_150, companionSdkSandboxUidOrNull(10_150))
        assertEquals(1_020_150, companionSdkSandboxUidOrNull(1_010_150))
        assertEquals(null, companionSdkSandboxUidOrNull(20_150))
        assertEquals(null, companionSdkSandboxUidOrNull(1_000))
        assertEquals(setOf(10_150, 20_150, 1_010_150, 1_020_150), expandWithSdkSandboxUids(listOf(10_150, 1_010_150), enabled = true))
        assertEquals(setOf(10_150), expandWithSdkSandboxUids(listOf(10_150), enabled = false))

        assertTrue(isExplicitlyRoutableUid(1_000))
        assertTrue(isExplicitlyRoutableUid(2_000))
        assertFalse(isExplicitlyRoutableUid(0))
        assertFalse(isExplicitlyRoutableUid(1_010))
        assertFalse(isExplicitlyRoutableUid(1_014))
        assertFalse(isExplicitlyRoutableUid(1_051))
        assertFalse(isExplicitlyRoutableUid(9_990))
    }
}
