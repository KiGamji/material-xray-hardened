package com.material.xray.core.android.platform

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.os.UserManager

/** True once the current user's credential-encrypted (CE) storage is unlocked. */
fun Context.isUserUnlocked(): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return true
    val userManager = getSystemService(UserManager::class.java) ?: return true
    return userManager.isUserUnlocked
}

/** Device-protected (DE) storage context readable during Direct Boot before first unlock. */
fun Context.deviceProtectedContext(): Context = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
    if (isDeviceProtectedStorage) this else createDeviceProtectedStorageContext()
} else {
    this
}

/**
 * Opens [name] in device-protected storage so Direct-Boot-aware components can read it before first
 * unlock, migrating any existing credential-encrypted file once the user is unlocked.
 */
fun deviceProtectedSharedPreferences(context: Context, name: String): SharedPreferences {
    val deContext = context.deviceProtectedContext()
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && deContext !== context && context.isUserUnlocked()) {
        try {
            deContext.moveSharedPreferencesFrom(context, name)
        } catch (_: IllegalStateException) {
        } catch (_: SecurityException) {
        }
    }
    return deContext.getSharedPreferences(name, Context.MODE_PRIVATE)
}
