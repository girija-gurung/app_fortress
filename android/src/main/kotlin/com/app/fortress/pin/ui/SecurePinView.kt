package com.app.fortress.pin.ui

import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.ContextWrapper
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.util.AttributeSet
import android.util.TypedValue
import android.view.Choreographer
import android.view.Gravity
import android.view.Window
import android.widget.FrameLayout
import android.os.Looper
import android.util.Base64
import com.app.fortress.pin.PinCapture
import com.app.fortress.pin.PinCaptureException
import com.app.fortress.R
import com.app.fortress.pin.SessionValidator
import com.app.fortress.pin.crypto.PinCrypto
import com.app.fortress.pin.integrity.IntegrityGuard
import com.app.fortress.pin.integrity.IntegrityOperation

/**
 * The only way to view a PIN with this SDK. There is no public API that returns the clear PIN:
 * the SDK, not the app, performs the View operation and renders the digits inside this view. The
 * clear PIN is never handed to app code and never exists as a String; it lives only in a
 * CharArray that is zero-filled when the PIN is wiped.
 *
 * Two steps, so the network call can be made outside the view while the one-time transport key
 * never leaves it:
 * 1. [prepareReveal] creates the one-time transport key, keeps it inside this view, and returns
 *    only the key wrapped with the session's RSA key. Put it in the `/v1/pin/view` request.
 * 2. [showPin] takes the response's encrypted PIN block, decrypts it with the kept key, shows the
 *    PIN, and zero-fills the key.
 * The kept key is zero-filled if [showPin] does not follow within 60 seconds, and on [clear],
 * detach, or when the host goes to the background.
 *
 * Display: after a successful [showPin], the view shows one card per digit (4 to 12, the recovered
 * PIN's length) in a row, all hidden (a neutral box, no digit). Tapping a card reveals its digit;
 * tapping it again hides it. Revealing a card hides any other revealed card, so at most one digit
 * is ever visible. If a 12-digit row would not fit the view's width, the cards shrink uniformly
 * so it stays on one line.
 *
 * Built-in behaviours, none of which the app needs to implement:
 * - One card at a time: at most one digit is visible at any moment.
 * - Auto-wipe: [revealTimeoutMillis] after the cards appear (30s by default) every card is hidden,
 *   the row is cleared and the digits are zero-filled.
 * - Memory wipe: the same happens on [clear], on detach, and when the host stops (goes to the
 *   background) or is destroyed.
 * - Focus masking: as soon as the host pauses or its window loses focus (notification shade, a
 *   dialog, the app switcher), every card is hidden at once, without animating, and taps are
 *   ignored until the host is resumed and focused again. Cards stay hidden after that; the user
 *   taps again to see a digit. The focus check matters because launchers show the task as a live
 *   tile in the app switcher while the Activity stays RESUMED, and FLAG_SECURE does not hide that
 *   live tile from the user's own eyes.
 * - Screen-capture protection: from [prepareReveal] until the PIN is wiped, the host
 *   Activity's window carries `FLAG_SECURE`, which blocks screenshots and screen recording and
 *   blanks the recents preview. Afterwards the SDK removes the flag only if it added it; a
 *   FLAG_SECURE the app set itself stays.
 * - Taps delivered through another app's overlay are ignored (tapjacking).
 *
 * The view must sit in the Activity's own window (not a Dialog or PopupWindow), otherwise
 * [prepareReveal] throws IllegalStateException rather than show an unprotected PIN.
 *
 * XML styling (look only; the SDK owns what is rendered): `app:pinCardWidth`,
 * `app:pinCardHeight`, `app:pinCardSpacing`, `app:pinCardCornerRadius`, `app:pinCardFaceColor`,
 * `app:pinCardBackColor`, `app:pinCardBackGlyphColor`, `app:pinCardStrokeColor`,
 * `app:pinTextSize`, `app:pinTextColor`, `app:pinRevealTimeoutMillis`.
 *
 * Platform scope: Android only. iOS is a separate follow-up, and iOS cannot block screenshots at
 * the OS level; there the SDK can only detect capture and blur.
 */
class SecurePinView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0,
) : FrameLayout(context, attrs, defStyleAttr) {

    /** PIN View is refused on any integrity signal, under any policy (design note §10). */
    private val integrity = IntegrityGuard(strict = true)

    /** Cards are hidden, cleared and zero-filled this long after they appear. */
    var revealTimeoutMillis: Long = DEFAULT_REVEAL_TIMEOUT_MILLIS
        set(value) {
            require(value > 0) { "revealTimeoutMillis must be positive" }
            field = value
        }

    private val cardsView = PinCardsView(context)

    /** Digit size on a revealed card; capped so it always fits the card. */
    var pinTextSizePx: Float
        get() = cardsView.textSizePx
        set(value) { cardsView.textSizePx = value }

    var pinTextColor: Int
        get() = cardsView.textColor
        set(value) { cardsView.textColor = value }

    var pinCardWidthPx: Float
        get() = cardsView.cardWidthPx
        set(value) { cardsView.cardWidthPx = value }

    var pinCardHeightPx: Float
        get() = cardsView.cardHeightPx
        set(value) { cardsView.cardHeightPx = value }

    var pinCardSpacingPx: Float
        get() = cardsView.cardSpacingPx
        set(value) { cardsView.cardSpacingPx = value }

    var pinCardCornerRadiusPx: Float
        get() = cardsView.cardCornerRadiusPx
        set(value) { cardsView.cardCornerRadiusPx = value }

    var pinCardFaceColor: Int
        get() = cardsView.cardFaceColor
        set(value) { cardsView.cardFaceColor = value }

    var pinCardBackColor: Int
        get() = cardsView.cardBackColor
        set(value) { cardsView.cardBackColor = value }

    var pinCardBackGlyphColor: Int
        get() = cardsView.backGlyphColor
        set(value) { cardsView.backGlyphColor = value }

    var pinCardStrokeColor: Int
        get() = cardsView.cardStrokeColor
        set(value) { cardsView.cardStrokeColor = value }

    /** True while the cards are shown (whether hidden or one is revealed). */
    val isRevealed: Boolean
        get() = pin != null

    /** The only reference to the clear PIN. Zero-filled before it is dropped. */
    private var pin: CharArray? = null

    /** The one-time transport key between [prepareReveal] and [showPin]. Zero-filled when dropped. */
    private var transportKey: ByteArray? = null

    private val timeoutRunnable = Runnable { clear() }
    private val keyExpiryRunnable = Runnable { clear() }

    /** The Activity whose window the SDK secured and whose lifecycle it observes. */
    private var host: Activity? = null
    private var secureWindow: Window? = null
    private var hostPaused = false
    private var windowFocused = true

    /** Focus masking: on pause or focus loss, hide every card at once and ignore taps. */
    private fun updateMask() {
        val masked = hostPaused || !windowFocused
        if (masked) cardsView.turnAllDown()
        cardsView.interactive = !masked
    }

    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
        super.onWindowFocusChanged(hasWindowFocus)
        windowFocused = hasWindowFocus
        updateMask()
    }

    private val hostCallbacks = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityPaused(activity: Activity) {
            if (activity !== host) return
            hostPaused = true
            updateMask()
        }

        override fun onActivityResumed(activity: Activity) {
            if (activity !== host) return
            hostPaused = false
            updateMask()
        }

        override fun onActivityStopped(activity: Activity) {
            if (activity === host) clear()
        }

        override fun onActivityDestroyed(activity: Activity) {
            if (activity === host) clear()
        }

        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
    }

    init {
        isSaveEnabled = false
        // Keep the digits away from screen readers, autofill and content capture.
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            importantForContentCapture = IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }

        val a = context.obtainStyledAttributes(attrs, R.styleable.SecurePinView, defStyleAttr, 0)
        try {
            val dm = resources.displayMetrics
            cardsView.textSizePx = a.getDimension(
                R.styleable.SecurePinView_pinTextSize,
                TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, DEFAULT_TEXT_SIZE_SP, dm),
            )
            cardsView.textColor = a.getColor(R.styleable.SecurePinView_pinTextColor, Color.BLACK)
            cardsView.cardWidthPx =
                a.getDimension(R.styleable.SecurePinView_pinCardWidth, cardsView.cardWidthPx)
            cardsView.cardHeightPx =
                a.getDimension(R.styleable.SecurePinView_pinCardHeight, cardsView.cardHeightPx)
            cardsView.cardSpacingPx =
                a.getDimension(R.styleable.SecurePinView_pinCardSpacing, cardsView.cardSpacingPx)
            cardsView.cardCornerRadiusPx = a.getDimension(
                R.styleable.SecurePinView_pinCardCornerRadius,
                cardsView.cardCornerRadiusPx,
            )
            cardsView.cardFaceColor =
                a.getColor(R.styleable.SecurePinView_pinCardFaceColor, cardsView.cardFaceColor)
            cardsView.cardBackColor =
                a.getColor(R.styleable.SecurePinView_pinCardBackColor, cardsView.cardBackColor)
            cardsView.backGlyphColor = a.getColor(
                R.styleable.SecurePinView_pinCardBackGlyphColor,
                cardsView.backGlyphColor,
            )
            cardsView.cardStrokeColor =
                a.getColor(R.styleable.SecurePinView_pinCardStrokeColor, cardsView.cardStrokeColor)
            revealTimeoutMillis = a.getInt(
                R.styleable.SecurePinView_pinRevealTimeoutMillis,
                DEFAULT_REVEAL_TIMEOUT_MILLIS.toInt(),
            ).toLong()
        } finally {
            a.recycle()
        }

        addView(
            cardsView,
            LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT, Gravity.CENTER),
        )
    }

    /**
     * Step 1 of PIN View: runs the device integrity check (any signal refuses View), applies
     * FLAG_SECURE, creates a one-time transport key and keeps it inside this view. Returns only
     * the key wrapped with [rsaPublicKeyBase64] (the session response's rsaPublicKey), for the
     * `wrappedTransportKeyBase64` field of `/v1/pin/view`. Any PIN already shown is wiped first.
     * Main thread only.
     *
     * @throws PinCaptureException [PinCapture.ERROR_DEVICE_INTEGRITY] (release builds),
     * [PinCapture.ERROR_INVALID_SESSION] or [PinCapture.ERROR_INTERNAL]: nothing is kept.
     * @throws IllegalStateException if the view is not attached to its host Activity's window
     * (screen-capture protection could not be guaranteed).
     */
    fun prepareReveal(rsaPublicKeyBase64: String): String {
        checkMainThread()
        clear()
        if (integrity.blocks(IntegrityOperation.VIEW)) {
            throw PinCapture.exception(PinCapture.ERROR_DEVICE_INTEGRITY)
        }
        if (!SessionValidator.hasStrongRsaKey(rsaPublicKeyBase64)) {
            throw PinCapture.exception(PinCapture.ERROR_INVALID_SESSION)
        }
        secureHost()
        val tk = PinCrypto.newTransportKey()
        try {
            val der = Base64.decode(rsaPublicKeyBase64, Base64.DEFAULT)
            val wrapped = Base64.encodeToString(PinCrypto.wrapTransportKey(tk, der), Base64.NO_WRAP)
            transportKey = tk
            postDelayed(keyExpiryRunnable, KEY_EXPIRY_MILLIS)
            return wrapped
        } catch (_: Exception) {
            // Never pass the cause on: crypto messages can quote their input.
            tk.fill(0)
            clear()
            throw PinCapture.exception(PinCapture.ERROR_INTERNAL)
        }
    }

    /**
     * Step 2 of PIN View: decrypts [pinBlockUnderTransportKeyBase64] (the `/v1/pin/view`
     * response's encrypted PIN block) with the key kept by [prepareReveal], zero-fills that key,
     * and shows the PIN as a row of hidden cards. Main thread only.
     *
     * @throws PinCaptureException [PinCapture.ERROR_REVEAL_NOT_PREPARED] (no prepared key, or it
     * expired), [PinCapture.ERROR_DEVICE_INTEGRITY] or [PinCapture.ERROR_INTERNAL] (the block
     * cannot be decrypted). Nothing is shown and the key is gone either way.
     */
    fun showPin(pinBlockUnderTransportKeyBase64: String) {
        checkMainThread()
        val tk = transportKey ?: throw PinCapture.exception(PinCapture.ERROR_REVEAL_NOT_PREPARED)
        transportKey = null
        removeCallbacks(keyExpiryRunnable)
        var block: ByteArray? = null
        try {
            if (integrity.blocks(IntegrityOperation.VIEW)) {
                clear()
                throw PinCapture.exception(PinCapture.ERROR_DEVICE_INTEGRITY)
            }
            if (secureWindow == null || !isAttachedToWindow) {
                clear()
                throw PinCapture.exception(PinCapture.ERROR_REVEAL_NOT_PREPARED)
            }
            val digits = try {
                block = Base64.decode(pinBlockUnderTransportKeyBase64, Base64.DEFAULT)
                PinCrypto.recoverPinChars(tk, block)
            } catch (_: Exception) {
                clear()
                throw PinCapture.exception(PinCapture.ERROR_INTERNAL)
            }
            show(digits)
        } finally {
            tk.fill(0)
            block?.fill(0)
        }
    }

    /**
     * Hides every card, removes the row and zero-fills the PIN. Main thread only; safe to call
     * when nothing is shown.
     */
    fun clear() {
        removeCallbacks(timeoutRunnable)
        removeCallbacks(keyExpiryRunnable)
        transportKey?.fill(0)
        transportKey = null
        cardsView.turnAllDown()
        cardsView.digits = null
        pin?.fill('\u0000')
        pin = null
        releaseHost()
    }

    private fun show(digits: CharArray) {
        pin = digits
        cardsView.digits = digits // every card starts hidden
        windowFocused = hasWindowFocus()
        updateMask()
        postDelayed(timeoutRunnable, revealTimeoutMillis)
    }

    /** Applies FLAG_SECURE to the host window and starts observing the host's lifecycle. */
    private fun secureHost() {
        val activity = findActivity(context)
        check(activity != null && isAttachedToWindow && rootView === activity.window.decorView) {
            "SecurePinView must be attached to its host Activity's window to reveal a PIN"
        }
        check(!activity.isFinishing) { "Host Activity is finishing" }
        val window = activity.window
        SecureWindowFlag.acquire(window)
        secureWindow = window
        host = activity
        hostPaused = false
        activity.application.registerActivityLifecycleCallbacks(hostCallbacks)
    }

    private fun releaseHost() {
        host?.application?.unregisterActivityLifecycleCallbacks(hostCallbacks)
        host = null
        hostPaused = false
        val window = secureWindow ?: return
        secureWindow = null
        // The digits were just removed: keep FLAG_SECURE until that blank frame is drawn, so no
        // capture can catch the last frame that still showed them.
        val choreographer = Choreographer.getInstance()
        choreographer.postFrameCallback {
            choreographer.postFrameCallback { SecureWindowFlag.release(window) }
        }
    }

    private fun findActivity(start: Context): Activity? {
        var c: Context? = start
        while (c is ContextWrapper) {
            if (c is Activity) return c
            c = c.baseContext
        }
        return null
    }

    override fun onDetachedFromWindow() {
        clear()
        super.onDetachedFromWindow()
    }

    private fun checkMainThread() =
        check(Looper.myLooper() == Looper.getMainLooper()) { "Call SecurePinView on the main thread" }

    private companion object {
        const val DEFAULT_REVEAL_TIMEOUT_MILLIS = 30_000L
        const val DEFAULT_TEXT_SIZE_SP = 28f
        const val KEY_EXPIRY_MILLIS = 60_000L
    }
}
