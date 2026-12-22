package com.material.xray.service

import com.material.xray.core.connection.VPN_SERVICE_INTERFACE_LABEL
import com.material.xray.core.model.RootConnectionBackend
import com.material.xray.core.xray.XrayState
import com.material.xray.core.xray.XrayStateReadResult

internal fun shouldUseRootService(
    requested: Boolean,
    available: Boolean,
    alwaysOnVpn: Boolean,
): Boolean = requested && available && !alwaysOnVpn

internal fun shouldFallbackFromRootToVpnService(
    interactiveConnect: Boolean,
    vpnPermissionGranted: Boolean,
    blockConnectionsWithoutVpn: Boolean = false,
): Boolean = interactiveConnect && vpnPermissionGranted && !blockConnectionsWithoutVpn

internal fun shouldEnforcePersistentRootLockdown(
    useRootService: Boolean,
    deviceTunnel: Boolean,
    blockConnectionsWithoutVpn: Boolean,
    alwaysOnVpn: Boolean,
): Boolean = useRootService && (deviceTunnel && blockConnectionsWithoutVpn) && !alwaysOnVpn

/**
 * Whether a root-managed runtime may still be installed and has to be cleaned before connecting.
 *
 * An unreadable state file may describe a live root runtime, so it is not mistaken for a clean
 * slate. Only root could have installed one, though: without root there is nothing to clean, and
 * a cleanup that can never succeed would block every connection attempt.
 */
internal suspend fun mayHaveRootRuntime(
    rootModeConfigured: Boolean,
    persistedState: XrayStateReadResult,
    isRootShellAvailable: suspend () -> Boolean,
): Boolean = when {
    rootModeConfigured -> true
    persistedState is XrayStateReadResult.Present -> persistedState.state.physicalInterface != VPN_SERVICE_INTERFACE_LABEL
    persistedState is XrayStateReadResult.Unreadable -> isRootShellAvailable()
    else -> false
}

internal fun XrayState?.canGuardBeforeCleanup(): Boolean {
    if (this == null) return false
    return tproxy != null || transitionGuard != null || ipRulesApplied || tunTransitionGuard
}

internal fun hasInterruptedRootSession(state: XrayState?): Boolean {
    if (state == null || state.physicalInterface == VPN_SERVICE_INTERFACE_LABEL) return false
    return state.rootConnectionBackend == RootConnectionBackend.Tproxy ||
        state.transitionGuard != null ||
        state.ipRulesApplied ||
        state.tunTransitionGuard
}

internal fun shouldCleanRecordedRootRuntime(state: XrayState?, connectIfMissing: Boolean): Boolean = connectIfMissing && state != null && state.physicalInterface != VPN_SERVICE_INTERFACE_LABEL
