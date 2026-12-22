package com.material.xray.core.runtime

import android.content.Context
import com.material.xray.core.android.platform.deviceProtectedContext
import com.material.xray.core.common.connection.ConnectionStateCoordinator
import com.material.xray.core.connection.VPN_SERVICE_INTERFACE_LABEL
import com.material.xray.core.connection.routing.RootKillSwitch
import com.material.xray.core.data.repository.SettingsRepository
import com.material.xray.core.model.ConnectionState
import com.material.xray.core.root.RootShell
import com.material.xray.core.xray.XrayStateReadResult
import com.material.xray.service.XrayService
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.koin.core.annotation.Singleton

/** Stops runtime state without opening the database before Android erases app data. */
@Singleton
class RecoveryResetManager(
    private val context: Context,
    private val stateCoordinator: ConnectionStateCoordinator,
    private val rootShell: RootShell,
    private val rootlessOrphanStopper: RootlessOrphanStopper,
    private val settingsRepository: SettingsRepository,
    private val directBootMirror: DirectBootMirror,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    suspend fun prepareForReset(): Boolean {
        if (stateCoordinator.state.value.requiresRuntimeDisconnect()) {
            XrayService.disconnect(context, force = true)
            val settled = withTimeoutOrNull(DISCONNECT_TIMEOUT_MILLIS) {
                stateCoordinator.state.first { !it.requiresRuntimeDisconnect() }
            }
            if (settled != ConnectionState.Disconnected) return false
        }

        return withContext(ioDispatcher) {
            val deContext = context.deviceProtectedContext()
            val mirrorSnapshot = directBootMirror.read()
            val recorded = appStateFile(context).readResult()
            val deRecorded = if (deContext !== context) appStateFile(deContext).readResult() else XrayStateReadResult.Absent
            val decision = combinedRootCleanupDecision(recorded, deRecorded)
            val cleaned = when (decision) {
                RootCleanupDecision.None -> {
                    if (recorded is XrayStateReadResult.Present) {
                        rootlessOrphanStopper.stop(recorded.state.xrayPid)
                    }
                    if (deRecorded is XrayStateReadResult.Present) {
                        rootlessOrphanStopper.stop(deRecorded.state.xrayPid)
                    }
                    val mayHaveLockdown = settingsRepository.useRootService.first() ||
                        mirrorSnapshot?.useRootService == true ||
                        deContext.filesDir.resolve(XrayService.ROOT_FAIL_CLOSED_MARKER_FILE).isFile
                    if (mayHaveLockdown || rootShell.isOpen()) {
                        if (rootShell.open(RootShell.NetworkNamespace.INIT)) {
                            RootKillSwitch(rootShell).remove()
                        } else {
                            !mayHaveLockdown
                        }
                    } else {
                        true
                    }
                }

                RootCleanupDecision.Required -> CleanupManager(context, rootShell).ensureCleanState()

                // Without the saved marks and route tables, fallback cleanup cannot prove that
                // root routing is gone. Keep the app data and require manual recovery.
                RootCleanupDecision.Unsafe -> false
            }
            if (cleaned) {
                directBootMirror.clear()
                context.filesDir.resolve(XrayService.WAITING_FOR_NETWORK_MARKER_FILE).delete()
                deContext.filesDir.resolve(XrayService.WAITING_FOR_NETWORK_MARKER_FILE).delete()
                deContext.filesDir.resolve(XrayService.ROOT_FAIL_CLOSED_MARKER_FILE).delete()
            }
            cleaned
        }
    }

    private companion object {
        const val DISCONNECT_TIMEOUT_MILLIS = 10_000L
    }
}

internal enum class RootCleanupDecision { None, Required, Unsafe }

internal fun combinedRootCleanupDecision(
    primary: XrayStateReadResult,
    secondary: XrayStateReadResult,
): RootCleanupDecision {
    val first = rootCleanupDecision(primary)
    val second = rootCleanupDecision(secondary)
    return when {
        first == RootCleanupDecision.Unsafe || second == RootCleanupDecision.Unsafe -> RootCleanupDecision.Unsafe
        first == RootCleanupDecision.Required || second == RootCleanupDecision.Required -> RootCleanupDecision.Required
        else -> RootCleanupDecision.None
    }
}

internal fun rootCleanupDecision(recorded: XrayStateReadResult): RootCleanupDecision = when (recorded) {
    XrayStateReadResult.Absent -> RootCleanupDecision.None

    is XrayStateReadResult.Present -> if (recorded.state.physicalInterface == VPN_SERVICE_INTERFACE_LABEL) {
        RootCleanupDecision.None
    } else {
        RootCleanupDecision.Required
    }

    XrayStateReadResult.Unreadable -> RootCleanupDecision.Unsafe
}
