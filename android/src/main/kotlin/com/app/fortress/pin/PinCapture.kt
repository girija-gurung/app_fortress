package com.app.fortress.pin

import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.ContextWrapper
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Base64
import android.view.Choreographer
import android.view.View
import android.view.Window
import com.app.fortress.pin.crypto.PinCrypto
import com.app.fortress.pin.integrity.IntegrityGuard
import com.app.fortress.pin.integrity.IntegrityOperation
import com.app.fortress.pin.ui.PinKeypadView
import com.app.fortress.pin.ui.SecurePinDigitsView
import com.app.fortress.pin.ui.SecurePinKeypad
import com.app.fortress.pin.ui.SecureWindowFlag

/**
 * One PIN screen: the digits of its fields and its [SecurePinKeypad], and their protection.
 *
 * - Fields are names ([addField]). Their digits live only here, in wipeable char buffers, and
 *   only the keypad types into them. This class never returns them: callers learn only how many
 *   digits a field holds, whether it is complete, and whether two fields match. The app draws
 *   the fields itself from those counts (in the Flutter plugin: Dart widgets).
 * - While a keypad is shown, the host window carries FLAG_SECURE (no screenshots or
 *   recordings), shared through [SecureWindowFlag] so an app's own FLAG_SECURE is kept.
 * - The keypad must sit directly in its Activity's window; otherwise it is refused
 *   ([Listener.onRefused] with [ERROR_INSECURE_HOST]) and accepts no input.
 * - Device integrity (design note §11.3), in release builds: the keypad accepts no input and
 *   nothing is encrypted on a device with a debugger or hooking framework attached, or on any
 *   integrity signal when [strictDeviceIntegrity] is set ([ERROR_DEVICE_INTEGRITY]).
 * - Every field is wiped when the app goes to the background, the Activity is destroyed or the
 *   last keypad goes away ([Listener.onWiped]); input is ignored while the Activity is paused.
 * - Focus is the app's choice ([focus]): the SDK never moves it, except to clear it on a wipe.
 * - [reveal] shows one field's digits for at most [REVEAL_MAX_MILLIS], drawn only by a
 *   [SecurePinDigitsView] (never handed to the app); they hide again on any wipe, when the app
 *   is paused, and at encryption.
 *
 * Errors carry codes only; the app owns the texts shown to the user. Main thread only.
 *
 * @param pinLength the number of digits each field takes (4 to 12).
 * @param strictDeviceIntegrity also refuse rooted devices and emulators.
 */
class PinCapture @JvmOverloads constructor(
    val pinLength: Int = DEFAULT_PIN_LENGTH,
    val strictDeviceIntegrity: Boolean = false,
) {

    private val integrity = IntegrityGuard(strictDeviceIntegrity)


    init {
        require(pinLength in MIN_PIN_LENGTH..MAX_PIN_LENGTH) {
            "pinLength must be $MIN_PIN_LENGTH to $MAX_PIN_LENGTH"
        }
    }

    /** Why the SDK wiped every field on its own. */
    enum class WipeReason { BACKGROUND, HOST_DESTROYED }

    /** Events for the host screen. None of them carries a digit. */
    interface Listener {
        /** A field's digit count changed. */
        fun onFieldChanged(fieldId: String, length: Int, complete: Boolean) {}

        /** The field that receives keypad input changed (null: none). */
        fun onFocusChanged(fieldId: String?) {}

        /** The keypad's OK key was pressed on a complete field. */
        fun onDone(fieldId: String) {}

        /** The SDK wiped every field (the app went to the background, or the screen closed). The focus is cleared. */
        fun onWiped(reason: WipeReason) {}

        /**
         * The keypad was refused and takes no input: [ERROR_INSECURE_HOST] (not directly in its
         * Activity's window) or [ERROR_DEVICE_INTEGRITY].
         */
        fun onRefused(errorCode: String) {}

        /** A field's digits were shown or hidden ([reveal]). Never carries the digits. */
        fun onRevealChanged(fieldId: String, shown: Boolean) {}
    }

    var listener: Listener? = null

    /** The field that receives keypad input, or null. */
    var focusedFieldId: String? = null
        private set

    private val fields = LinkedHashMap<String, PinBuffer>()
    private val keypads = ArrayList<SecurePinKeypad>()
    private val digitViews = ArrayList<SecurePinDigitsView>()
    private val revealed = HashSet<String>()
    private val handler = Handler(Looper.getMainLooper())
    private val hideTimers = HashMap<String, Runnable>()

    private var attachedViews = 0
    private var host: Activity? = null
    private var secureWindow: Window? = null
    private var hostPaused = false

    // ---------------------------------------------------------------- public queries and actions

    /** Adds the field [fieldId] (empty). Names are the app's choice, unique per capture. */
    fun addField(fieldId: String) {
        checkMainThread()
        require(fieldId.isNotEmpty()) { "fieldId must not be empty" }
        require(!fields.containsKey(fieldId)) { "Two fields use the fieldId $fieldId" }
        fields[fieldId] = PinBuffer()
        notifyChanged(fieldId)
    }

    /**
     * Shows ([show] true) or hides the digits of [fieldId] in its [SecurePinDigitsView]. They hide
     * by themselves after [REVEAL_MAX_MILLIS]. Showing needs the keypad on screen (the screen is
     * then protected); otherwise nothing is shown.
     */
    fun reveal(fieldId: String, show: Boolean) {
        checkMainThread()
        require(fields.containsKey(fieldId)) { "Unknown fieldId: $fieldId" }
        if (!show) {
            hide(fieldId)
            return
        }
        if (keypads.isEmpty() || hostPaused || fieldId in revealed) return
        revealed += fieldId
        val timer = Runnable { hide(fieldId) }
        hideTimers[fieldId] = timer
        handler.postDelayed(timer, REVEAL_MAX_MILLIS)
        refreshDigitViews(fieldId)
        listener?.onRevealChanged(fieldId, true)
    }

    /** Whether [fieldId]'s digits are shown. */
    fun isRevealed(fieldId: String): Boolean = fieldId in revealed

    /** Wipes and removes the field [fieldId]. */
    fun removeField(fieldId: String) {
        checkMainThread()
        hide(fieldId)
        val f = fields.remove(fieldId) ?: return
        f.wipe()
        if (focusedFieldId == fieldId) setFocus(null) else refreshKeypads()
    }

    /** Gives [fieldId] the keypad input. */
    fun focus(fieldId: String) {
        checkMainThread()
        require(fields.containsKey(fieldId)) { "Unknown fieldId: $fieldId" }
        setFocus(fieldId)
    }

    /** How many digits [fieldId] holds (0 when unknown). */
    fun length(fieldId: String): Int = fields[fieldId]?.length ?: 0

    /** Whether [fieldId] holds exactly [pinLength] digits. */
    fun isComplete(fieldId: String): Boolean = length(fieldId) == pinLength

    /**
     * Whether both fields are complete and hold the same digits. Compared in constant time inside
     * the SDK; only the answer leaves it.
     */
    fun fieldsMatch(fieldIdA: String, fieldIdB: String): Boolean {
        checkMainThread()
        val a = fields[fieldIdA] ?: return false
        val b = fields[fieldIdB] ?: return false
        if (a.length != pinLength || b.length != pinLength) return false
        return a.contentEquals(b)
    }

    /** Wipes one field. */
    fun clear(fieldId: String) {
        checkMainThread()
        val f = fields[fieldId] ?: return
        f.wipe()
        notifyChanged(fieldId)
    }

    /** Wipes every field and clears the focus. */
    fun clearAll() {
        checkMainThread()
        wipeAll(reason = null)
    }

    // ----------------------------------------------------------------------------- encryption

    /**
     * Set PIN: checks that [newFieldId] and [confirmFieldId] are complete and identical, then
     * encrypts the PIN for the session whose RSA key is [rsaPublicKeyBase64] (the session
     * response's rsaPublicKey). Returns ciphertext only.
     *
     * On success every field is wiped (one PIN screen, one operation). A failed check
     * ([ERROR_FIELD_INCOMPLETE], [ERROR_PIN_MISMATCH]) wipes nothing, so the app can decide what
     * to clear; any other failure wipes every field.
     *
     * @throws PinCaptureException with only an error code.
     */
    fun encryptSet(newFieldId: String, confirmFieldId: String, rsaPublicKeyBase64: String): EncryptedPin =
        encryptNewPin(newFieldId, confirmFieldId, rsaPublicKeyBase64)

    /** Reset PIN: same checks and result as [encryptSet]. */
    fun encryptReset(newFieldId: String, confirmFieldId: String, rsaPublicKeyBase64: String): EncryptedPin =
        encryptNewPin(newFieldId, confirmFieldId, rsaPublicKeyBase64)

    /**
     * Change PIN: checks that all three fields are complete, that the new PIN and its
     * confirmation are identical and that the new PIN differs from the current one, then encrypts
     * both PINs under one transport key. Same wiping rules as [encryptSet].
     *
     * @throws PinCaptureException with only an error code.
     */
    fun encryptChange(
        oldFieldId: String,
        newFieldId: String,
        confirmFieldId: String,
        rsaPublicKeyBase64: String,
    ): EncryptedPinChange {
        checkMainThread()
        requireComplete(oldFieldId)
        requireComplete(newFieldId)
        requireComplete(confirmFieldId)
        if (!fieldsMatch(newFieldId, confirmFieldId)) throw refusal(ERROR_PIN_MISMATCH)
        if (fieldsMatch(oldFieldId, newFieldId)) throw refusal(ERROR_PIN_SAME_AS_OLD)
        return encryptAndWipe(rsaPublicKeyBase64) { tk, der ->
            EncryptedPinChange(
                wrappedTransportKeyBase64 = encode(PinCrypto.wrapTransportKey(tk, der)),
                oldPinBlockBase64 = encryptField(tk, oldFieldId),
                newPinBlockBase64 = encryptField(tk, newFieldId),
            )
        }
    }

    private fun encryptNewPin(newFieldId: String, confirmFieldId: String, key: String): EncryptedPin {
        checkMainThread()
        requireComplete(newFieldId)
        requireComplete(confirmFieldId)
        if (!fieldsMatch(newFieldId, confirmFieldId)) throw refusal(ERROR_PIN_MISMATCH)
        return encryptAndWipe(key) { tk, der ->
            EncryptedPin(
                wrappedTransportKeyBase64 = encode(PinCrypto.wrapTransportKey(tk, der)),
                pinBlockBase64 = encryptField(tk, newFieldId),
            )
        }
    }

    /**
     * Validates the session key, runs [block] with a fresh one-time transport key, then zero-fills
     * the key and wipes every field, whatever happens.
     */
    private fun <T> encryptAndWipe(rsaPublicKeyBase64: String, block: (ByteArray, ByteArray) -> T): T {
        try {
            // Checked again here: a debugger can be attached after the screen opened.
            if (integrity.blocks(IntegrityOperation.SET)) throw refusal(ERROR_DEVICE_INTEGRITY)
            if (!SessionValidator.hasStrongRsaKey(rsaPublicKeyBase64)) {
                throw refusal(ERROR_INVALID_SESSION)
            }
            val der = Base64.decode(rsaPublicKeyBase64, Base64.DEFAULT)
            val tk = PinCrypto.newTransportKey()
            try {
                return block(tk, der)
            } finally {
                tk.fill(0)
            }
        } catch (e: PinCaptureException) {
            throw e
        } catch (_: Exception) {
            // Never pass the cause on: crypto messages can quote their input.
            throw refusal(ERROR_INTERNAL)
        } finally {
            wipeAll(reason = null)
        }
    }

    /** The field's PIN as an encrypted Format 1 block; every copy of the digits is zero-filled. */
    private fun encryptField(tk: ByteArray, fieldId: String): String =
        withDigits(fieldId) { buffer, length ->
            val pin = buffer.copyOf(length)
            try {
                val block = PinCrypto.formatOneBlock(pin)
                try {
                    encode(PinCrypto.encryptBlock(tk, block))
                } finally {
                    block.fill(0)
                }
            } finally {
                pin.fill('\u0000')
            }
        }

    private fun requireComplete(fieldId: String) {
        if (!isComplete(fieldId)) throw refusal(ERROR_FIELD_INCOMPLETE)
    }

    private fun refusal(code: String) = exception(code)

    private fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    // ----------------------------------------------------------------- views (internal API)

    internal fun attachKeypad(keypad: SecurePinKeypad): Boolean {
        if (!attachView(keypad)) return false
        keypads += keypad
        refreshKeypads()
        return true
    }

    internal fun attachDigits(view: SecurePinDigitsView): Boolean {
        if (!attachView(view)) return false
        digitViews += view
        return true
    }

    internal fun detachDigits(view: SecurePinDigitsView) {
        if (!digitViews.remove(view)) return
        detachView()
    }

    /**
     * Runs [block] with the digits of [fieldId] only while they are revealed, for the
     * [SecurePinDigitsView] to draw. Never hand these digits to app code.
     */
    internal fun drawRevealed(fieldId: String, block: (CharArray, Int) -> Unit) {
        if (fieldId !in revealed || hostPaused) return
        fields[fieldId]?.withDigits(block)
    }

    internal fun detachKeypad(keypad: SecurePinKeypad) {
        if (!keypads.remove(keypad)) return
        // No keypad, no PIN screen: nothing typed may stay in memory.
        if (keypads.isEmpty()) wipeAll(WipeReason.HOST_DESTROYED)
        detachView()
    }

    /** A key from a [SecurePinKeypad]: 0-9, [PinKeypadView.KEY_DELETE] or [PinKeypadView.KEY_OK]. */
    internal fun onKey(key: Int) {
        if (hostPaused) return
        val id = focusedFieldId ?: return
        val f = fields[id] ?: return
        when (key) {
            PinKeypadView.KEY_DELETE -> if (f.deleteLast()) notifyChanged(id)
            PinKeypadView.KEY_OK -> if (f.length == pinLength) listener?.onDone(id)
            in 0..9 -> if (f.length < pinLength && f.append('0' + key)) notifyChanged(id)
        }
    }

    /**
     * Runs [block] with the digits of [fieldId] (a buffer and its length). For the SDK's own
     * encryption only: never hand these digits to app code.
     */
    internal fun <T> withDigits(fieldId: String, block: (CharArray, Int) -> T): T {
        val f = checkNotNull(fields[fieldId]) { "Unknown fieldId: $fieldId" }
        check(f.length == pinLength) { "Field $fieldId is not complete" }
        return f.withDigits(block)
    }

    // ---------------------------------------------------------------------- host protection

    private fun attachView(view: View): Boolean {
        val activity = findActivity(view.context)
        val inActivityWindow = activity != null &&
            !activity.isFinishing &&
            view.rootView === activity.window.decorView &&
            (host == null || host === activity)
        if (!inActivityWindow) {
            listener?.onRefused(ERROR_INSECURE_HOST)
            return false
        }
        if (integrity.blocks(IntegrityOperation.SET)) {
            listener?.onRefused(ERROR_DEVICE_INTEGRITY)
            return false
        }
        if (attachedViews == 0) {
            val window = activity!!.window
            SecureWindowFlag.acquire(window)
            secureWindow = window
            host = activity
            hostPaused = false
            activity.application.registerActivityLifecycleCallbacks(hostCallbacks)
        }
        attachedViews++
        return true
    }

    private fun detachView() {
        if (attachedViews == 0) return
        if (--attachedViews > 0) return
        host?.application?.unregisterActivityLifecycleCallbacks(hostCallbacks)
        host = null
        hostPaused = false
        val window = secureWindow ?: return
        secureWindow = null
        // Keep FLAG_SECURE until the last frame of the PIN screen has been drawn.
        val choreographer = Choreographer.getInstance()
        choreographer.postFrameCallback {
            choreographer.postFrameCallback { SecureWindowFlag.release(window) }
        }
    }

    private val hostCallbacks = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityPaused(activity: Activity) {
            if (activity !== host) return
            hostPaused = true
            hideAll()
            refreshKeypads()
        }

        override fun onActivityResumed(activity: Activity) {
            if (activity !== host) return
            hostPaused = false
            refreshKeypads()
        }

        override fun onActivityStopped(activity: Activity) {
            if (activity === host) wipeAll(WipeReason.BACKGROUND)
        }

        override fun onActivityDestroyed(activity: Activity) {
            if (activity === host) wipeAll(WipeReason.HOST_DESTROYED)
        }

        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
    }

    // ----------------------------------------------------------------------------- internals

    private fun setFocus(fieldId: String?) {
        val changed = focusedFieldId != fieldId
        focusedFieldId = fieldId
        refreshKeypads()
        if (!changed) return
        listener?.onFocusChanged(fieldId)
    }

    private fun hide(fieldId: String) {
        hideTimers.remove(fieldId)?.let { handler.removeCallbacks(it) }
        if (!revealed.remove(fieldId)) return
        refreshDigitViews(fieldId)
        listener?.onRevealChanged(fieldId, false)
    }

    private fun hideAll() = revealed.toList().forEach { hide(it) }

    private fun refreshDigitViews(fieldId: String) =
        digitViews.forEach { if (it.fieldId == fieldId) it.invalidate() }

    private fun wipeAll(reason: WipeReason?) {
        hideAll()
        fields.values.forEach { it.wipe() }
        fields.keys.forEach { notifyChanged(it) }
        setFocus(null)
        reason?.let { listener?.onWiped(it) }
    }

    private fun notifyChanged(fieldId: String) {
        refreshKeypads()
        refreshDigitViews(fieldId)
        val len = length(fieldId)
        listener?.onFieldChanged(fieldId, len, len == pinLength)
    }

    private fun refreshKeypads() {
        val focused = focusedFieldId?.let { fields[it] }
        keypads.forEach {
            it.setInputState(
                interactive = !hostPaused && focused != null,
                okEnabled = focused?.length == pinLength,
            )
        }
    }

    private fun checkMainThread() =
        check(Looper.myLooper() == Looper.getMainLooper()) { "Call PinCapture on the main thread" }

    private fun findActivity(start: Context): Activity? {
        var c: Context? = start
        while (c is ContextWrapper) {
            if (c is Activity) return c
            c = c.baseContext
        }
        return null
    }

    companion object {
        const val DEFAULT_PIN_LENGTH = 4
        const val MIN_PIN_LENGTH = 4
        const val MAX_PIN_LENGTH = 12

        /** The longest time [reveal] shows a field's digits. */
        const val REVEAL_MAX_MILLIS = 10_000L

        /** A field is not complete. Nothing was wiped. */
        const val ERROR_FIELD_INCOMPLETE = "SDK_FIELD_INCOMPLETE"

        /** The new PIN and its confirmation differ. Nothing was wiped. */
        const val ERROR_PIN_MISMATCH = "SDK_PIN_MISMATCH"

        /** Change PIN: the new PIN is the current one. Nothing was wiped. */
        const val ERROR_PIN_SAME_AS_OLD = "SDK_PIN_SAME_AS_OLD"

        /** The session's RSA key is missing, malformed or weaker than 2048 bits. Fields wiped. */
        const val ERROR_INVALID_SESSION = "SDK_INVALID_SESSION"

        /** Encryption failed. Fields wiped. */
        const val ERROR_INTERNAL = "SDK_INTERNAL_ERROR"

        /** The device failed the SDK's integrity check (release builds). Fields wiped. */
        const val ERROR_DEVICE_INTEGRITY = "E-DEVICE-INTEGRITY"

        /** A PIN view is not directly in its Activity's window, so it cannot be protected. */
        const val ERROR_INSECURE_HOST = "SDK_INSECURE_HOST"

        /** SecurePinView.showPin was called without a matching prepareReveal (or it expired). */
        const val ERROR_REVEAL_NOT_PREPARED = "SDK_REVEAL_NOT_PREPARED"

        internal fun exception(code: String) = PinCaptureException(code, code)
    }
}
