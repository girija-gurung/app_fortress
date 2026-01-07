package com.app.fortress.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Debug
import android.provider.Settings

class DebuggerDetector(
    private val context: Context,
    private val nativeCheck: () -> Boolean,
    private val nativeHookCheck: () -> Boolean
) {
    fun isDebuggerAttached(): Boolean {
        return Debug.isDebuggerConnected() || 
               (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) ||
               nativeCheck()
    }

    fun isHookingDetected(): Boolean {
        return nativeHookCheck()
    }
}
