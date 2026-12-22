package com.material.xray.core.runtime

import android.content.Context
import com.material.xray.core.android.platform.deviceProtectedSharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.koin.core.annotation.Singleton

@Singleton
class AlwaysOnVpnState(
    context: Context,
) {
    private val preferences = deviceProtectedSharedPreferences(context, PREFERENCES_NAME)
    private val _active = MutableStateFlow(preferences.getBoolean(KEY_ACTIVE, false))
    val active: StateFlow<Boolean> = _active.asStateFlow()

    fun update(active: Boolean) {
        if (_active.value == active) return
        _active.value = active
        preferences.edit().putBoolean(KEY_ACTIVE, active).commit()
    }

    private companion object {
        const val PREFERENCES_NAME = "always_on_vpn"
        const val KEY_ACTIVE = "active"
    }
}
