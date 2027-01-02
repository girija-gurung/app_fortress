package com.app.fortress.pin.ui

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Camera
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.view.MotionEvent
import android.view.View
import android.view.animation.AccelerateDecelerateInterpolator
import kotlin.math.ceil
import kotlin.math.max
import kotlin.math.min

/**
 * One card per PIN digit, in a row. Every card starts hidden (a neutral box, no digit). Tapping a
 * card reveals its digit with a short flip; tapping it again hides it. Revealing a card hides any
 * other revealed card, so at most one digit is ever visible.
 *
 * A digit is drawn only for the single card whose [turnedUp] flag is set, and only on its face
 * side. Turning one card up clears every other card's flag in the same step, so a card that is
 * still animating closed shows a blank face, never its digit.
 *
 * The digits are drawn straight from a borrowed [CharArray] with [Canvas.drawText], one char at a
 * time. No String, CharSequence or per-card TextView copy of a digit is ever created. The array is
 * not owned here: [SecurePinView] fills it, zero-fills it and drops the reference.
 */
internal class PinCardsView(context: Context) : View(context) {

    private val density = resources.displayMetrics.density

    private val cardPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = density
    }
    private val digitPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
        color = Color.BLACK
    }
    private val glyphPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        typeface = Typeface.DEFAULT_BOLD
    }

    private val camera = Camera()
    private val matrix = Matrix()
    private val rect = RectF()

    /** Borrowed, never copied. Null when nothing is held; the row is then empty. */
    var digits: CharArray? = null
        set(value) {
            cancelFlips()
            field = value
            val n = value?.size ?: 0
            turnedUp = BooleanArray(n)
            progress = FloatArray(n)
            animators = arrayOfNulls(n)
            requestLayout()
            invalidate()
        }

    /** Per card: whether it is (or is flipping towards) revealed. At most one is true. */
    private var turnedUp = BooleanArray(0)

    /** Per card: 0 = hidden, 1 = revealed; in between while flipping. */
    private var progress = FloatArray(0)
    private var animators = arrayOfNulls<ValueAnimator>(0)

    /** While false, taps are ignored (host paused or window unfocused). */
    var interactive: Boolean = true

    var cardWidthPx: Float = 48f * density
        set(value) { field = value; requestLayout(); invalidate() }
    var cardHeightPx: Float = 64f * density
        set(value) { field = value; requestLayout(); invalidate() }
    var cardSpacingPx: Float = 8f * density
        set(value) { field = value; requestLayout(); invalidate() }
    var cardCornerRadiusPx: Float = 10f * density
        set(value) { field = value; invalidate() }
    var cardFaceColor: Int = Color.WHITE
        set(value) { field = value; invalidate() }
    var cardBackColor: Int = 0xFFE9EDF3.toInt()
        set(value) { field = value; invalidate() }
    var cardStrokeColor: Int = 0x33000000
        set(value) { field = value; invalidate() }
    var backGlyphColor: Int = 0xFF9AA4B2.toInt()
        set(value) { field = value; invalidate() }

    var textSizePx: Float
        get() = digitPaint.textSize
        set(value) {
            digitPaint.textSize = value
            invalidate()
        }

    var textColor: Int
        get() = digitPaint.color
        set(value) {
            digitPaint.color = value
            invalidate()
        }

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        isSaveEnabled = false
        // Tapjacking: ignore taps delivered through an overlay drawn by another app.
        filterTouchesWhenObscured = true
        // Keep the perspective comparable across screen densities.
        camera.setLocation(0f, 0f, -8f * density)
    }

    /** Hides every card at once, without animating (used for masking and wiping). */
    fun turnAllDown() {
        cancelFlips()
        turnedUp.fill(false)
        progress.fill(0f)
        invalidate()
    }

    private fun cancelFlips() {
        for (i in animators.indices) {
            animators[i]?.cancel()
            animators[i] = null
        }
    }

    /** Reveals [index] (hiding any other revealed card) or, if it is revealed, hides it. */
    private fun toggle(index: Int) {
        val reveal = !turnedUp[index]
        if (reveal) {
            // One open card at a time. Clearing the flag hides the other digit immediately; the
            // card then animates closed with a blank face.
            for (j in turnedUp.indices) {
                if (j != index && turnedUp[j]) {
                    turnedUp[j] = false
                    animateTo(j, 0f)
                }
            }
        }
        turnedUp[index] = reveal
        animateTo(index, if (reveal) 1f else 0f)
        invalidate()
    }

    private fun animateTo(index: Int, target: Float) {
        animators[index]?.cancel()
        animators[index] = ValueAnimator.ofFloat(progress[index], target).apply {
            duration = FLIP_DURATION_MS
            interpolator = AccelerateDecelerateInterpolator()
            addUpdateListener {
                // A wipe may have replaced the arrays mid-flip.
                if (index < progress.size && animators[index] === it) {
                    progress[index] = it.animatedValue as Float
                    invalidate()
                }
            }
            start()
        }
    }

    // ---- layout ----

    private fun rowWidth(count: Int, scale: Float): Float =
        (count * cardWidthPx + max(0, count - 1) * cardSpacingPx) * scale

    /** Cards shrink uniformly when the row would not fit [innerWidth]. */
    private fun scaleFor(count: Int, innerWidth: Int): Float {
        if (count == 0) return 1f
        val needed = rowWidth(count, 1f)
        return if (innerWidth in 1 until ceil(needed).toInt()) innerWidth / needed else 1f
    }

    private fun scale(count: Int): Float = scaleFor(count, width - paddingLeft - paddingRight)

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val count = digits?.size ?: 0
        val desiredW = ceil(rowWidth(count, 1f)).toInt() + paddingLeft + paddingRight
        val w = resolveSize(desiredW, widthMeasureSpec)
        val s = scaleFor(count, w - paddingLeft - paddingRight)
        val h = if (count == 0) 0 else ceil(cardHeightPx * s).toInt()
        setMeasuredDimension(w, resolveSize(h + paddingTop + paddingBottom, heightMeasureSpec))
    }

    private fun cardLeft(index: Int, count: Int, s: Float): Float {
        val inner = width - paddingLeft - paddingRight
        val start = paddingLeft + (inner - rowWidth(count, s)) / 2f
        return start + index * (cardWidthPx + cardSpacingPx) * s
    }

    // ---- drawing ----

    override fun onDraw(canvas: Canvas) {
        val chars = digits ?: return
        val n = chars.size
        val s = scale(n)
        val w = cardWidthPx * s
        val h = cardHeightPx * s
        val top = paddingTop + (height - paddingTop - paddingBottom - h) / 2f
        for (i in 0 until n) {
            val left = cardLeft(i, n, s)
            val angle = progress[i] * 180f
            val showFace = angle > 90f
            camera.save()
            camera.rotateY(if (showFace) angle - 180f else angle)
            camera.getMatrix(matrix)
            camera.restore()
            val cx = left + w / 2f
            val cy = top + h / 2f
            matrix.preTranslate(-cx, -cy)
            matrix.postTranslate(cx, cy)

            canvas.save()
            canvas.concat(matrix)
            rect.set(left, top, left + w, top + h)
            val r = cardCornerRadiusPx * s
            cardPaint.color = if (showFace) cardFaceColor else cardBackColor
            canvas.drawRoundRect(rect, r, r, cardPaint)
            strokePaint.color = cardStrokeColor
            canvas.drawRoundRect(rect, r, r, strokePaint)
            if (showFace && turnedUp[i]) {
                drawCentered(canvas, chars, i, cx, cy, digitPaint, textSizeFor(h))
            } else if (!showFace) {
                glyphPaint.color = backGlyphColor
                drawCentered(canvas, BACK_GLYPH, 0, cx, cy, glyphPaint, h * 0.42f)
            }
            canvas.restore()
        }
    }

    /** The configured text size, capped so the digit always fits a (possibly shrunk) card. */
    private fun textSizeFor(cardHeight: Float): Float {
        val configured = digitPaint.textSize
        val cap = cardHeight * 0.6f
        return if (configured <= 0f) cap else min(configured, cap)
    }

    private fun drawCentered(
        canvas: Canvas,
        chars: CharArray,
        index: Int,
        cx: Float,
        cy: Float,
        paint: Paint,
        size: Float,
    ) {
        val saved = paint.textSize
        paint.textSize = size
        val fm = paint.fontMetrics
        val baseline = cy - (fm.ascent + fm.descent) / 2f
        canvas.drawText(chars, index, 1, cx, baseline, paint)
        paint.textSize = saved
    }

    // ---- touch ----

    @SuppressLint("ClickableViewAccessibility") // Deliberately hidden from accessibility.
    override fun onTouchEvent(event: MotionEvent): Boolean {
        val n = digits?.size ?: return false
        if (n == 0) return false
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> return interactive && cardAt(event.x, event.y, n) >= 0
            MotionEvent.ACTION_UP -> {
                val index = cardAt(event.x, event.y, n)
                if (interactive && index >= 0) {
                    toggle(index)
                    return true
                }
            }
        }
        return interactive
    }

    private fun cardAt(x: Float, y: Float, n: Int): Int {
        val s = scale(n)
        val h = cardHeightPx * s
        val top = paddingTop + (height - paddingTop - paddingBottom - h) / 2f
        if (y < top || y > top + h) return -1
        for (i in 0 until n) {
            val left = cardLeft(i, n, s)
            if (x >= left && x <= left + cardWidthPx * s) return i
        }
        return -1
    }

    override fun onDetachedFromWindow() {
        cancelFlips()
        super.onDetachedFromWindow()
    }

    private companion object {
        const val FLIP_DURATION_MS = 220L
        // The hidden-card glyph is a constant, never the PIN.
        val BACK_GLYPH = charArrayOf('•')
    }
}
