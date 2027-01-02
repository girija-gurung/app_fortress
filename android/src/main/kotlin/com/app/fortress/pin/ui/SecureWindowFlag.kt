package com.app.fortress.pin.ui

import android.view.Window
import android.view.WindowManager
import java.util.WeakHashMap

/**
 * Reference-counts the SDK's use of [WindowManager.LayoutParams.FLAG_SECURE] per window, so
 * several SecurePinViews on one screen share it, and a FLAG_SECURE the app set itself is never
 * removed. The plugin's screen protection goes through [setByApp], so that neither side can turn
 * off the flag while the other one needs it. Main thread only.
 */
internal object SecureWindowFlag {

    private class Holds(var appWantsFlag: Boolean) {
        var count = 0
    }

    private val holds = WeakHashMap<Window, Holds>()

    fun acquire(window: Window) {
        val h = holds.getOrPut(window) {
            val alreadySecure =
                window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
            if (!alreadySecure) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            Holds(appWantsFlag = alreadySecure)
        }
        h.count++
    }

    fun release(window: Window) {
        val h = holds[window] ?: return
        if (--h.count > 0) return
        holds.remove(window)
        if (!h.appWantsFlag) window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    /**
     * Turns the app's own screen protection on or off. While a PIN view is shown the flag stays on
     * either way, and [enabled] applies once the view is gone.
     *
     * @return whether the window now is as [enabled] asks.
     */
    fun setByApp(window: Window, enabled: Boolean): Boolean {
        val h = holds[window]
        h?.appWantsFlag = enabled
        if (enabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else if (h == null) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        return enabled || h == null
    }
}
