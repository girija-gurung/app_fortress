package com.app.fortress.pin.ui

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Typeface
import android.util.TypedValue
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import java.security.SecureRandom
import kotlin.math.min

/**
 * The secure PIN pad's keys, drawn by the SDK on one canvas: digits 0-9, delete and OK, in a 3x4
 * grid. It is not an EditText and never brings up the system keyboard or an IME, and it keeps no
 * record of what was typed: each tap is passed to [onKey] and forgotten.
 *
 * Layout: 1-9 on the first three rows, then delete, 0, OK. With [randomised], the ten digits are
 * shuffled over the ten digit positions on every [layoutKeys]; delete and OK keep their places.
 */
internal class PinKeypadView(context: Context) : View(context) {

    private val density = resources.displayMetrics.density

    /** Called with 0-9, [KEY_DELETE] or [KEY_OK]. */
    var onKey: ((Int) -> Unit)? = null

    /** While false, taps are ignored and the keys are dimmed. */
    var interactive: Boolean = false
        set(value) {
            if (!value) pressedSlot = NONE
            field = value
            invalidate()
        }

    /** OK is drawn dimmed and ignored until enough digits are entered. */
    var okEnabled: Boolean = false
        set(value) { field = value; invalidate() }

    var randomised: Boolean = false

    var keyColor: Int = 0xFFF1F3F6.toInt()
        set(value) { field = value; invalidate() }
    var keyPressedColor: Int = 0xFFD5DBE3.toInt()
        set(value) { field = value; invalidate() }
    var keyCornerRadiusPx: Float = 12f * density
        set(value) { field = value; invalidate() }
    var keyHeightPx: Float = 56f * density
        set(value) { field = value; requestLayout(); invalidate() }
    var keySpacingPx: Float = 10f * density
        set(value) { field = value; requestLayout(); invalidate() }

    var keyTextColor: Int
        get() = textPaint.color
        set(value) {
            textPaint.color = value
            glyphPaint.color = value
            invalidate()
        }

    var keyTextSizePx: Float
        get() = textPaint.textSize
        set(value) {
            textPaint.textSize = value
            glyphPaint.strokeWidth = value / GLYPH_STROKE_DIVISOR
            invalidate()
        }

    private val keyPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        typeface = Typeface.DEFAULT_BOLD
        color = 0xFF1A1F2B.toInt()
    }
    private val glyphPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
        color = 0xFF1A1F2B.toInt()
    }
    private val rect = RectF()
    private val path = Path()
    private val random = SecureRandom()

    /** What each of the 12 slots (row-major) holds: a digit 0-9, [KEY_DELETE] or [KEY_OK]. */
    private val slots = IntArray(SLOT_COUNT)

    private var pressedSlot = NONE

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        isSaveEnabled = false
        isSoundEffectsEnabled = false
        // Tapjacking: ignore taps delivered through an overlay drawn by another app.
        filterTouchesWhenObscured = true
        keyTextSizePx = TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_SP,
            24f,
            resources.displayMetrics,
        )
        layoutKeys()
    }

    /** Places the keys; shuffles the digits when [randomised]. */
    fun layoutKeys() {
        val digits = intArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 0)
        if (randomised) {
            for (i in digits.size - 1 downTo 1) {
                val j = random.nextInt(i + 1)
                val t = digits[i]
                digits[i] = digits[j]
                digits[j] = t
            }
        }
        for (i in 0 until 9) slots[i] = digits[i]
        slots[DELETE_SLOT] = KEY_DELETE
        slots[ZERO_SLOT] = digits[9]
        slots[OK_SLOT] = KEY_OK
        pressedSlot = NONE
        invalidate()
    }

    /** For tests: the key a slot holds. */
    internal fun keyAtSlotForTest(slot: Int): Int = slots[slot]

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val wanted = (COLUMNS * keyHeightPx * WIDTH_PER_KEY_HEIGHT +
            (COLUMNS - 1) * keySpacingPx).toInt() + paddingLeft + paddingRight
        val height = (ROWS * keyHeightPx + (ROWS - 1) * keySpacingPx).toInt() +
            paddingTop + paddingBottom
        setMeasuredDimension(
            resolveSize(wanted, widthMeasureSpec),
            resolveSize(height, heightMeasureSpec),
        )
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val alpha = if (interactive) OPAQUE else DIMMED
        for (slot in 0 until SLOT_COUNT) {
            slotRect(slot, rect)
            keyPaint.color = if (slot == pressedSlot) keyPressedColor else keyColor
            keyPaint.alpha = alpha * (keyPaint.color ushr 24) / OPAQUE
            canvas.drawRoundRect(rect, keyCornerRadiusPx, keyCornerRadiusPx, keyPaint)
            when (val key = slots[slot]) {
                KEY_DELETE -> drawDelete(canvas, alpha)
                KEY_OK -> drawOk(canvas, if (okEnabled) alpha else alpha * DIMMED / OPAQUE)
                else -> {
                    textPaint.alpha = alpha
                    val y = rect.centerY() - (textPaint.descent() + textPaint.ascent()) / 2
                    canvas.drawText(DIGIT_LABELS, key, 1, rect.centerX(), y, textPaint)
                }
            }
        }
    }

    /** A backspace outline with a cross, drawn as a path so it needs no symbol font. */
    private fun drawDelete(canvas: Canvas, alpha: Int) {
        val s = min(rect.height(), rect.width()) * GLYPH_SCALE
        val cx = rect.centerX()
        val cy = rect.centerY()
        val left = cx - s * 0.75f
        val right = cx + s * 0.75f
        val top = cy - s / 2
        val bottom = cy + s / 2
        path.reset()
        path.moveTo(left, cy)
        path.lineTo(left + s / 2, top)
        path.lineTo(right, top)
        path.lineTo(right, bottom)
        path.lineTo(left + s / 2, bottom)
        path.close()
        val x0 = cx - s * 0.05f
        val d = s * 0.22f
        path.moveTo(x0 - d + s * 0.12f, cy - d)
        path.lineTo(x0 + d + s * 0.12f, cy + d)
        path.moveTo(x0 + d + s * 0.12f, cy - d)
        path.lineTo(x0 - d + s * 0.12f, cy + d)
        glyphPaint.alpha = alpha
        canvas.drawPath(path, glyphPaint)
    }

    private fun drawOk(canvas: Canvas, alpha: Int) {
        val s = min(rect.height(), rect.width()) * GLYPH_SCALE
        val cx = rect.centerX()
        val cy = rect.centerY()
        path.reset()
        path.moveTo(cx - s * 0.55f, cy)
        path.lineTo(cx - s * 0.15f, cy + s * 0.4f)
        path.lineTo(cx + s * 0.6f, cy - s * 0.4f)
        glyphPaint.alpha = alpha
        canvas.drawPath(path, glyphPaint)
    }

    private fun slotRect(slot: Int, out: RectF) {
        val contentW = width - paddingLeft - paddingRight
        val contentH = height - paddingTop - paddingBottom
        val keyW = (contentW - (COLUMNS - 1) * keySpacingPx) / COLUMNS
        val keyH = (contentH - (ROWS - 1) * keySpacingPx) / ROWS
        val col = slot % COLUMNS
        val row = slot / COLUMNS
        val left = paddingLeft + col * (keyW + keySpacingPx)
        val top = paddingTop + row * (keyH + keySpacingPx)
        out.set(left, top, left + keyW, top + keyH)
    }

    private fun slotAt(x: Float, y: Float): Int {
        for (slot in 0 until SLOT_COUNT) {
            slotRect(slot, rect)
            if (rect.contains(x, y)) return slot
        }
        return NONE
    }

    // Taps are not exposed to accessibility services: the pad is hidden from them on purpose.
    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (!interactive) return false
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                pressedSlot = slotAt(event.x, event.y)
                invalidate()
                return pressedSlot != NONE
            }
            MotionEvent.ACTION_UP -> {
                val slot = pressedSlot
                pressedSlot = NONE
                invalidate()
                if (slot != NONE && slot == slotAt(event.x, event.y)) press(slot)
                return true
            }
            MotionEvent.ACTION_CANCEL -> {
                pressedSlot = NONE
                invalidate()
                return true
            }
        }
        return true
    }

    /** Delivers the key in [slot] as if tapped. Also used by tests. */
    internal fun press(slot: Int) {
        if (!interactive) return
        val key = slots[slot]
        if (key == KEY_OK && !okEnabled) return
        performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
        onKey?.invoke(key)
    }

    /** For tests: the slot holding [key]. */
    internal fun slotOf(key: Int): Int = slots.indexOf(key)

    companion object {
        const val KEY_DELETE = -1
        const val KEY_OK = -2

        private const val NONE = -1
        private const val COLUMNS = 3
        private const val ROWS = 4
        private const val SLOT_COUNT = COLUMNS * ROWS
        private const val DELETE_SLOT = 9
        private const val ZERO_SLOT = 10
        private const val OK_SLOT = 11
        private const val WIDTH_PER_KEY_HEIGHT = 1.6f
        private const val GLYPH_SCALE = 0.36f
        private const val GLYPH_STROKE_DIVISOR = 11f
        private const val OPAQUE = 255
        private const val DIMMED = 110

        /** Key labels, drawn one char at a time. These are key names, not PIN digits. */
        private val DIGIT_LABELS = charArrayOf('0', '1', '2', '3', '4', '5', '6', '7', '8', '9')
    }
}
