package com.material.xray.core.android.xray

import android.content.Context
import com.material.xray.core.android.platform.deviceProtectedContext
import com.material.xray.core.android.platform.isUserUnlocked
import com.material.xray.core.xray.XrayPaths
import java.io.File
import org.koin.core.annotation.Singleton

/** [XrayPaths] in the app's private files and the installer's native library directory. */
@Singleton(binds = [XrayPaths::class])
class AndroidXrayPaths(private val context: Context) : XrayPaths {
    private val storageContext: Context
        get() = if (context.isUserUnlocked()) context else context.deviceProtectedContext()

    override val filesDir: File
        get() = storageContext.filesDir

    override val cacheDir: File
        get() = storageContext.cacheDir

    override val nativeLibraryDir: File?
        get() = context.applicationInfo.nativeLibraryDir?.let(::File)
}
