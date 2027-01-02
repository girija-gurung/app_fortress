package com.app.fortress.pin.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.os.Build
import android.util.AttributeSet
import android.view.View
import com.app.fortress.pin.PinCapture

/**
 * Draws the digits of one field of a [PinCapture], only while [PinCapture.reveal] shows them, and
 * nothing else: transparent, no boxes. The app draws the boxes and lays this view exactly over
 * them, then gives the boxes' geometry ([boxWidthPx], [boxSpacingPx]); the digits are centred
 * in each box. Hidden from accessibility, autofill and content capture; it never takes input.
 *
 * Set [capture] and [fieldId] before the view is shown.
 */
class SecurePinDigitsView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0,
) : View(context, attrs, defStyleAttr) {

    private val density = resources.displayMetrics.density

    var fieldId: String = ""

    var capture: PinCapture? = null
        set(value) {
            if (field === value) return
            unregister()
            field = value
            if (isAttachedToWindow) register()
        }

    var boxWidthPx: Float = 48f * density
        set(value) { field = value; invalidate() }
    var boxSpacingPx: Float = 12f * density
        set(value) { field = value; invalidate() }
    var textColor: Int = 0xFF0F172A.toInt()
        set(value) { field = value; paint.color = value; invalidate() }
    var textSizePx: Float = 20f * density
        set(value) { field = value; paint.textSize = value; invalidate() }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = textColor
        textSize = textSizePx
        textAlign = Paint.Align.CENTER
    }
    private var registered = false

    init {
        isSaveEnabled = false
        isClickable = false
        isFocusable = false
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            importantForContentCapture = IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        register()
    }

    override fun onDetachedFromWindow() {
        unregister()
        super.onDetachedFromWindow()
    }

    private fun register() {
        if (registered) return
        val c = capture ?: return
        check(fieldId.isNotEmpty()) { "Set fieldId before showing a SecurePinDigitsView" }
        registered = c.attachDigits(this)
    }

    private fun unregister() {
        if (!registered) return
        registered = false
        capture?.detachDigits(this)
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        if (!registered) return
        val c = capture ?: return
        val n = c.pinLength
        val total = n * boxWidthPx + (n - 1) * boxSpacingPx
        val left = (width - total) / 2f
        val baseline = height / 2f - (paint.descent() + paint.ascent()) / 2f
        // Draws straight from the SDK's buffer: no String of the digits is ever made.
        c.drawRevealed(fieldId) { digits, length ->
            for (i in 0 until length) {
                val x = left + i * (boxWidthPx + boxSpacingPx) + boxWidthPx / 2f
                canvas.drawText(digits, i, 1, x, baseline, paint)
            }
        }
    }
}
