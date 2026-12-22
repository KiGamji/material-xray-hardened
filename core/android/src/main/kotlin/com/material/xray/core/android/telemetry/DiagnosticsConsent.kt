package com.material.xray.core.android.telemetry

import android.content.Context
import com.material.xray.core.android.platform.deviceProtectedContext
import com.material.xray.core.android.platform.isUserUnlocked
import com.material.xray.core.telemetry.DiagnosticsConsentMirror

/** The [DiagnosticsConsentMirror] in device-protected no-backup storage, readable before Koin and first unlock. */
fun diagnosticsConsentMirror(context: Context): DiagnosticsConsentMirror {
    val deContext = context.deviceProtectedContext()
    val deFile = deContext.noBackupFilesDir.resolve(DiagnosticsConsentMirror.FILE_NAME)
    if (deContext !== context && context.isUserUnlocked() && !deFile.exists()) {
        try {
            val legacyFile = context.noBackupFilesDir.resolve(DiagnosticsConsentMirror.FILE_NAME)
            if (legacyFile.isFile) {
                deFile.parentFile?.mkdirs()
                legacyFile.copyTo(deFile, overwrite = true)
                legacyFile.delete()
            }
        } catch (_: java.io.IOException) {
        } catch (_: SecurityException) {
        } catch (_: IllegalStateException) {
        }
    }
    return DiagnosticsConsentMirror(deFile)
}
