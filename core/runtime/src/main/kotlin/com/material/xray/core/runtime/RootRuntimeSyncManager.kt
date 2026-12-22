package com.material.xray.core.runtime

import android.content.Context
import com.material.xray.core.data.platform.RootRuntimeSync
import com.material.xray.core.data.repository.SettingsRepository
import com.material.xray.core.root.RootShell
import com.material.xray.service.XrayService
import kotlinx.coroutines.flow.first
import org.koin.core.annotation.Singleton

@Singleton(binds = [RootRuntimeSync::class])
class RootRuntimeSyncManager(
    private val context: Context,
    private val settingsRepository: SettingsRepository,
    private val directBootMirrorUpdater: DirectBootMirrorUpdater,
    private val rootShell: RootShell,
) : RootRuntimeSync {
    override suspend fun syncAfterSettingsRestore() {
        directBootMirrorUpdater.refreshNow()
        if (settingsRepository.useRootService.first() || rootShell.isOpen()) {
            XrayService.syncRootLockdown(context)
        }
    }
}
