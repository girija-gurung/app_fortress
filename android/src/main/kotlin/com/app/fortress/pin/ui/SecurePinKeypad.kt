package com.app.fortress.pin.ui

import android.content.Context
import android.os.Build
import android.os.Parcelable
import android.util.AttributeSet
import android.util.SparseArray
import android.widget.FrameLayout
import com.app.fortress.pin.PinCapture

/**
 * The SDK's secure keypad for a [PinCapture]: digits 0-9, delete and OK, drawn by the SDK. It
 * types into the capture's focused field. It never brings up the system keyboard,
 * keeps no record of what was typed, and is hidden from accessibility, autofill and content
 * capture. With [isKeypadRandomised], the digits are shuffled every time it is shown.
 *
 * Set [capture] before the view is shown.
 */
class SecurePinKeypad @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0,
) : FrameLayout(context, attrs, defStyleAttr) {

    /** The PIN screen this keypad types into. */
    var capture: PinCapture? = null
        set(value) {
            if (field === value) return
            unregister()
            field = value
            if (isAttachedToWindow) register()
        }

    private val keypad = PinKeypadView(context)
    private var registered = false

    // ---------------------------------------------------------------------------- theming

    var isKeypadRandomised: Boolean
        get() = keypad.randomised
        set(value) {
            keypad.randomised = value
            keypad.layoutKeys()
        }
    var keyColor: Int
        get() = keypad.keyColor
        set(value) { keypad.keyColor = value }
    var keyPressedColor: Int
        get() = keypad.keyPressedColor
        set(value) { keypad.keyPressedColor = value }
    var keyTextColor: Int
        get() = keypad.keyTextColor
        set(value) { keypad.keyTextColor = value }
    var keyTextSizePx: Float
        get() = keypad.keyTextSizePx
        set(value) { keypad.keyTextSizePx = value }
    var keyCornerRadiusPx: Float
        get() = keypad.keyCornerRadiusPx
        set(value) { keypad.keyCornerRadiusPx = value }
    var keyHeightPx: Float
        get() = keypad.keyHeightPx
        set(value) { keypad.keyHeightPx = value }
    var keySpacingPx: Float
        get() = keypad.keySpacingPx
        set(value) { keypad.keySpacingPx = value }

    init {
        isSaveEnabled = false
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            importantForContentCapture = IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }
        keypad.onKey = { key -> if (registered) capture?.onKey(key) }
        addView(keypad, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))
    }

    /** Called by [PinCapture]. */
    internal fun setInputState(interactive: Boolean, okEnabled: Boolean) {
        keypad.interactive = interactive
        keypad.okEnabled = okEnabled
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        keypad.layoutKeys() // a fresh shuffle each time the keypad is shown, when randomised
        register()
    }

    override fun onDetachedFromWindow() {
        unregister()
        super.onDetachedFromWindow()
    }

    private fun register() {
        if (registered) return
        val c = capture ?: return
        registered = c.attachKeypad(this)
        if (!registered) setInputState(interactive = false, okEnabled = false)
    }

    private fun unregister() {
        if (!registered) return
        registered = false
        setInputState(interactive = false, okEnabled = false)
        capture?.detachKeypad(this)
    }

    override fun dispatchSaveInstanceState(container: SparseArray<Parcelable>) =
        dispatchFreezeSelfOnly(container)

    override fun dispatchRestoreInstanceState(container: SparseArray<Parcelable>) =
        dispatchThawSelfOnly(container)
}
