package com.app.fortress.pin.flutter

import android.content.Context
import android.view.View
import com.app.fortress.pin.PinCapture
import com.app.fortress.pin.ui.SecurePinDigitsView
import com.app.fortress.pin.ui.SecurePinKeypad
import com.app.fortress.pin.ui.SecurePinView
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.StandardMessageCodec
import io.flutter.plugin.platform.PlatformView
import io.flutter.plugin.platform.PlatformViewFactory

/*
 * The SDK's own views (keypad and PIN View cards; the PIN fields are Dart widgets), shown inside Flutter as platform views (Hybrid Composition on the Dart
 * side, so they sit directly in the Activity window, as the SDK requires).
 *
 * Dart sends only ids and look settings when a view is created: colours as ARGB numbers, sizes
 * in logical pixels (dp). Nothing comes back from these views except through the capture's
 * events, which carry no digits.
 */

internal const val VIEW_TYPE_KEYPAD = "app_fortress/pin_keypad"
internal const val VIEW_TYPE_REVEAL = "app_fortress/pin_reveal"
internal const val VIEW_TYPE_DIGITS = "app_fortress/pin_digits"

private fun captureFor(p: Map<*, *>, channel: MethodChannel): PinCapture = CaptureRegistry.getOrCreate(
    p["capture"] as String,
    (p["pinLength"] as? Number)?.toInt() ?: PinCapture.DEFAULT_PIN_LENGTH,
    p["strictDeviceIntegrity"] as? Boolean ?: false,
    channel,
)

/** Theme values from Dart: colours (ARGB, may arrive as Long) and dp sizes. */
private class Theme(private val values: Map<*, *>?, private val density: Float) {
    fun color(key: String, apply: (Int) -> Unit) {
        (values?.get(key) as? Number)?.let { apply(it.toLong().toInt()) }
    }

    fun dp(key: String, apply: (Float) -> Unit) {
        (values?.get(key) as? Number)?.let { apply(it.toFloat() * density) }
    }

    fun flag(key: String, apply: (Boolean) -> Unit) {
        (values?.get(key) as? Boolean)?.let(apply)
    }

    fun long(key: String, apply: (Long) -> Unit) {
        (values?.get(key) as? Number)?.let { apply(it.toLong()) }
    }
}

private fun theme(context: Context, p: Map<*, *>) =
    Theme(p["theme"] as? Map<*, *>, context.resources.displayMetrics.density)

/** The secure keypad of a PIN screen. */
internal class PinKeypadFactory(private val channel: MethodChannel) :
    PlatformViewFactory(StandardMessageCodec.INSTANCE) {
    override fun create(context: Context, viewId: Int, args: Any?): PlatformView {
        val p = args as Map<*, *>
        val view = SecurePinKeypad(context)
        theme(context, p).apply {
            color("keyColor") { view.keyColor = it }
            color("keyPressedColor") { view.keyPressedColor = it }
            color("keyTextColor") { view.keyTextColor = it }
            dp("keyTextSize") { view.keyTextSizePx = it }
            dp("keyCornerRadius") { view.keyCornerRadiusPx = it }
            dp("keyHeight") { view.keyHeightPx = it }
            dp("keySpacing") { view.keySpacingPx = it }
            flag("randomised") { view.isKeypadRandomised = it }
        }
        view.capture = captureFor(p, channel)
        return object : PlatformView {
            override fun getView(): View = view
            override fun dispose() {
                view.capture = null
            }
        }
    }
}

/** The eye: draws one field's digits over the Dart boxes while the capture reveals them. */
internal class PinDigitsFactory(private val channel: MethodChannel) :
    PlatformViewFactory(StandardMessageCodec.INSTANCE) {
    override fun create(context: Context, viewId: Int, args: Any?): PlatformView {
        val p = args as Map<*, *>
        val view = SecurePinDigitsView(context)
        view.fieldId = p["field"] as String
        theme(context, p).apply {
            dp("boxWidth") { view.boxWidthPx = it }
            dp("boxSpacing") { view.boxSpacingPx = it }
            color("textColor") { view.textColor = it }
            dp("textSize") { view.textSizePx = it }
        }
        view.capture = captureFor(p, channel)
        return object : PlatformView {
            override fun getView(): View = view
            override fun dispose() {
                view.capture = null
            }
        }
    }
}

/** The PIN View cards. Dart drives it with prepareReveal / showPin through the channel. */
internal class PinRevealFactory : PlatformViewFactory(StandardMessageCodec.INSTANCE) {
    override fun create(context: Context, viewId: Int, args: Any?): PlatformView {
        val p = args as Map<*, *>
        val id = p["view"] as String
        val view = SecurePinView(context)
        theme(context, p).apply {
            color("cardFaceColor") { view.pinCardFaceColor = it }
            color("cardBackColor") { view.pinCardBackColor = it }
            color("cardBackGlyphColor") { view.pinCardBackGlyphColor = it }
            color("cardStrokeColor") { view.pinCardStrokeColor = it }
            color("textColor") { view.pinTextColor = it }
            dp("textSize") { view.pinTextSizePx = it }
            dp("cardWidth") { view.pinCardWidthPx = it }
            dp("cardHeight") { view.pinCardHeightPx = it }
            dp("cardSpacing") { view.pinCardSpacingPx = it }
            dp("cardCornerRadius") { view.pinCardCornerRadiusPx = it }
            long("revealTimeoutMillis") { view.revealTimeoutMillis = it }
        }
        CaptureRegistry.registerReveal(id, view)
        return object : PlatformView {
            override fun getView(): View = view
            override fun dispose() {
                view.clear() // wipes the PIN and the one-time key
                CaptureRegistry.unregisterReveal(id, view)
            }
        }
    }
}
