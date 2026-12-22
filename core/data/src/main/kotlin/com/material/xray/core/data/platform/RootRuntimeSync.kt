package com.material.xray.core.data.platform

/** Refreshes device-protected boot state and kernel lockdown after settings are restored in bulk. */
fun interface RootRuntimeSync {
    suspend fun syncAfterSettingsRestore()
}
