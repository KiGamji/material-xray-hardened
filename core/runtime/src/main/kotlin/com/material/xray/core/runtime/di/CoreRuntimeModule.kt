package com.material.xray.core.runtime.di

import android.content.Context
import com.material.xray.core.runtime.DirectBootMirror
import org.koin.core.annotation.ComponentScan
import org.koin.core.annotation.Module
import org.koin.core.annotation.Singleton

@Module
@ComponentScan("com.material.xray.core.runtime", "com.material.xray.service")
class CoreRuntimeModule {

    @Singleton
    fun directBootMirror(context: Context): DirectBootMirror = DirectBootMirror(context)
}
