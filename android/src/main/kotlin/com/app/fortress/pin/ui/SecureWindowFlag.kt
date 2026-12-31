package com.app.fortress.pin.ui

import android.view.Window
import android.view.WindowManager
import java.util.WeakHashMap

/**
 * Reference-counts the SDK's use of [WindowManager.LayoutParams.FLAG_SECURE] per window, so
 * several SecurePinViews on one screen share it, and a FLAG_SECURE the app set itself is never
 * removed. Main thread only.
 */
internal object SecureWindowFlag {

    private class Holds(val sdkAddedFlag: Boolean) {
        var count = 0
    }

    private val holds = WeakHashMap<Window, Holds>()

    fun acquire(window: Window) {
        val h = holds.getOrPut(window) {
            val alreadySecure =
                window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
            if (!alreadySecure) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            Holds(sdkAddedFlag = !alreadySecure)
        }
        h.count++
    }

    fun release(window: Window) {
        val h = holds[window] ?: return
        if (--h.count > 0) return
        holds.remove(window)
        if (h.sdkAddedFlag) window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}
