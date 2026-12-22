package com.material.xray.core.model

private const val PER_USER_RANGE = 100_000
private const val APP_ID_MIN = 10_000
private const val APP_ID_MAX = 99_999
private const val FIRST_REGULAR_APP_ID = 10_000
private const val LAST_REGULAR_APP_ID = 19_999
private const val SDK_SANDBOX_UID_OFFSET = 10_000
private const val SYSTEM_PACKAGE_APP_ID_MIN = 1_000
private const val SYSTEM_PACKAGE_APP_ID_MAX = 9_999

// Core link-layer and root proxy daemon UIDs that must never be swept into app routing rules.
private val PROTECTED_DAEMON_APP_IDS = setOf(
    1_010, // AID_WIFI
    1_014, // AID_DHCP
    1_051, // AID_DNS / netd
    9_990, // ROOT_CORE_UID
)

data class AppIdentity(
    val profileId: Int,
    val packageName: String,
) {
    val key: String = appKey(profileId, packageName)
}

fun appKey(profileId: Int, packageName: String): String = "$profileId:$packageName"

fun parseAppKey(value: String): AppIdentity {
    val profile = value.substringBefore(':').toIntOrNull()
    val packageName = value.substringAfter(':', missingDelimiterValue = value)
    return if (profile != null && packageName != value) {
        AppIdentity(profileId = profile, packageName = packageName)
    } else {
        AppIdentity(profileId = 0, packageName = value)
    }
}

fun profileIdForUid(uid: Int): Int = if (uid > 0) uid / PER_USER_RANGE else 0

fun isApplicationUid(uid: Int): Boolean {
    if (uid <= 0) return false
    val appId = uid % PER_USER_RANGE
    return appId in APP_ID_MIN..APP_ID_MAX
}

/**
 * Whether [uid] may be targeted by an explicit per-app proxy or bypass rule. Includes non-daemon
 * system-package UIDs (`1000..9999`) so user-assigned system apps are honored in Root TUN/TPROXY.
 */
fun isExplicitlyRoutableUid(uid: Int): Boolean {
    if (uid <= 0) return false
    val appId = uid % PER_USER_RANGE
    return appId in APP_ID_MIN..APP_ID_MAX ||
        (appId in SYSTEM_PACKAGE_APP_ID_MIN..SYSTEM_PACKAGE_APP_ID_MAX && appId !in PROTECTED_DAEMON_APP_IDS)
}

/**
 * Returns the Android 13+ companion SDK Sandbox UID (`uid + 10000`, appId `20000..29999`) for a
 * regular application UID (`appId in 10000..19999`) in the same user profile, or null otherwise.
 */
fun companionSdkSandboxUidOrNull(uid: Int): Int? {
    if (uid <= 0) return null
    val appId = uid % PER_USER_RANGE
    return if (appId in FIRST_REGULAR_APP_ID..LAST_REGULAR_APP_ID) uid + SDK_SANDBOX_UID_OFFSET else null
}

fun expandWithSdkSandboxUids(uids: Iterable<Int>, enabled: Boolean): Set<Int> = buildSet {
    for (uid in uids) {
        add(uid)
        if (enabled) companionSdkSandboxUidOrNull(uid)?.let(::add)
    }
}

fun uidForProfile(profileId: Int, uid: Int): Int {
    if (uid <= 0) return uid
    val appId = uid % PER_USER_RANGE
    return profileId.coerceAtLeast(0) * PER_USER_RANGE + appId
}

fun appUidRangeForProfile(profileId: Int): IntRange {
    val base = profileId.coerceAtLeast(0) * PER_USER_RANGE
    return (base + APP_ID_MIN)..(base + APP_ID_MAX)
}
