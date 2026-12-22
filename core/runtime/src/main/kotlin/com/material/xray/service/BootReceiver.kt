package com.material.xray.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import com.material.xray.core.android.platform.deviceProtectedContext
import com.material.xray.core.android.platform.isUserUnlocked
import com.material.xray.core.data.repository.SettingsRepository
import com.material.xray.core.runtime.DirectBootMirror
import com.material.xray.core.runtime.DirectBootSnapshot
import com.material.xray.core.runtime.appStateFile
import com.material.xray.core.xray.XrayStateReadResult
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import org.koin.core.component.KoinComponent
import org.koin.core.component.inject

class BootReceiver(
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : BroadcastReceiver(),
    KoinComponent {

    private val settingsRepo: SettingsRepository by inject()
    private val directBootMirror: DirectBootMirror by inject()

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (!isHandledBootAction(action)) return

        val pendingResult = goAsync()
        CoroutineScope(ioDispatcher).launch {
            // A detached coroutine has no other handler; an escaped exception here would crash
            // the whole app process in the middle of automatic connection handling.
            runCatching { autoConnectIfConfigured(context, action) }
                .onFailure { error -> Log.e(TAG, "Automatic connection failed", error) }
            pendingResult.finish()
        }
    }

    private suspend fun autoConnectIfConfigured(context: Context, action: String) {
        if (!context.isUserUnlocked()) {
            if (shouldStartDirectBootService(action, userUnlocked = false, snapshot = directBootMirror.read())) {
                XrayService.startDirectBoot(context)
            }
            return
        }
        if (action == Intent.ACTION_LOCKED_BOOT_COMPLETED) return

        val autoConnect = settingsRepo.autoConnect.first()
        val useRootService = settingsRepo.useRootService.first()
        val deviceTunnel = settingsRepo.deviceTunnel.first()
        val enforceRootLockdown = useRootService && deviceTunnel && settingsRepo.blockConnectionsWithoutVpn.first()
        val deContext = context.deviceProtectedContext()
        val hasRecordedRuntime = action == Intent.ACTION_MY_PACKAGE_REPLACED &&
            hasRecordedPackageReplacementRuntime(context, deContext)
        val recoverAfterReplacement = shouldRecoverAfterPackageReplacement(
            action = action,
            autoConnect = autoConnect,
            hasRecordedRuntime = hasRecordedRuntime,
        )
        if (!autoConnect && !recoverAfterReplacement) {
            if (enforceRootLockdown) XrayService.syncRootLockdown(context)
            return
        }

        val needsVpnConsent = deviceTunnel && !useRootService
        val vpnPermissionGranted = !needsVpnConsent || VpnService.prepare(context) == null
        if (!vpnPermissionGranted) return

        if (recoverAfterReplacement) {
            XrayService.recoverAfterPackageReplacement(context)
        } else {
            XrayService.autoConnect(context)
        }
    }

    private companion object {
        private const val TAG = "BootReceiver"
    }
}

internal fun isHandledBootAction(action: String?): Boolean = action == Intent.ACTION_LOCKED_BOOT_COMPLETED ||
    action == Intent.ACTION_BOOT_COMPLETED ||
    action == Intent.ACTION_MY_PACKAGE_REPLACED

internal fun shouldStartDirectBootService(
    action: String?,
    userUnlocked: Boolean,
    snapshot: DirectBootSnapshot?,
): Boolean = !userUnlocked &&
    isHandledBootAction(action) &&
    snapshot?.requiresDirectBootAction == true

internal fun shouldRecoverAfterPackageReplacement(
    action: String?,
    autoConnect: Boolean,
    hasRecordedRuntime: Boolean,
): Boolean = action == Intent.ACTION_MY_PACKAGE_REPLACED && (autoConnect || hasRecordedRuntime)

private fun hasRecordedPackageReplacementRuntime(context: Context, deContext: Context): Boolean = appStateFile(context).readResult() !is XrayStateReadResult.Absent ||
    (deContext !== context && appStateFile(deContext).readResult() !is XrayStateReadResult.Absent) ||
    context.filesDir.resolve(XrayService.WAITING_FOR_NETWORK_MARKER_FILE).isFile ||
    deContext.filesDir.resolve(XrayService.WAITING_FOR_NETWORK_MARKER_FILE).isFile ||
    deContext.filesDir.resolve(XrayService.ROOT_FAIL_CLOSED_MARKER_FILE).isFile
