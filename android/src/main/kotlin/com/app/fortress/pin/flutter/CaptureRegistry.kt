package com.app.fortress.pin.flutter

import com.app.fortress.pin.PinCapture
import com.app.fortress.pin.ui.SecurePinView
import io.flutter.plugin.common.MethodChannel

/**
 * The PIN screens (one SDK [PinCapture] each) and the PIN View widgets that Dart created, by id.
 * Forwards the SDK's events to Dart. None of them carries a digit. Main thread only.
 */
internal object CaptureRegistry {

    private val captures = HashMap<String, PinCapture>()
    private val revealViews = HashMap<String, SecurePinView>()

    // ------------------------------------------------------------------------ PIN screens

    /**
     * The capture [id], created with these settings if Dart has not created it yet. Its events go to
     * [channel], the one of the engine that shows the PIN screen: an app can run more engines, for
     * example to handle push messages in the background.
     */
    fun getOrCreate(
        id: String,
        pinLength: Int,
        strictDeviceIntegrity: Boolean,
        channel: MethodChannel,
    ): PinCapture =
        captures.getOrPut(id) {
            PinCapture(pinLength, strictDeviceIntegrity).also { it.listener = Forwarder(id, channel) }
        }

    fun get(id: String): PinCapture =
        captures[id] ?: throw IllegalArgumentException("Unknown PIN screen: $id")

    fun dispose(id: String) {
        val capture = captures.remove(id) ?: return
        capture.clearAll()
        capture.listener = null
    }

    /** Wipes and forgets the captures of an engine that is going away. */
    fun disposeAll(channel: MethodChannel) {
        val ids = captures.filterValues { (it.listener as? Forwarder)?.channel === channel }.keys
        ids.toList().forEach { id ->
            captures[id]?.listener = null // the engine can no longer receive events
            dispose(id)
        }
    }

    // ---------------------------------------------------------------------- View widgets

    fun registerReveal(id: String, view: SecurePinView) {
        revealViews[id] = view
    }

    fun unregisterReveal(id: String, view: SecurePinView) {
        if (revealViews[id] === view) revealViews.remove(id)
    }

    fun reveal(id: String): SecurePinView =
        revealViews[id] ?: throw IllegalArgumentException("Unknown PIN view: $id")

    // ------------------------------------------------------------------------- events

    /** Sends the SDK's events to Dart: counts, field names, yes/no and codes only. */
    private class Forwarder(
        private val captureId: String,
        val channel: MethodChannel,
    ) : PinCapture.Listener {
        override fun onFieldChanged(fieldId: String, length: Int, complete: Boolean) =
            send("onFieldChanged", "field" to fieldId, "length" to length, "complete" to complete)

        override fun onFocusChanged(fieldId: String?) = send("onFocusChanged", "field" to fieldId)

        override fun onDone(fieldId: String) = send("onDone", "field" to fieldId)

        override fun onWiped(reason: PinCapture.WipeReason) = send("onWiped", "reason" to reason.name)

        override fun onRefused(errorCode: String) = send("onRefused", "errorCode" to errorCode)

        override fun onRevealChanged(fieldId: String, shown: Boolean) =
            send("onRevealChanged", "field" to fieldId, "shown" to shown)

        private fun send(method: String, vararg values: Pair<String, Any?>) {
            channel.invokeMethod(method, mapOf<String, Any?>("capture" to captureId, *values))
        }
    }
}
