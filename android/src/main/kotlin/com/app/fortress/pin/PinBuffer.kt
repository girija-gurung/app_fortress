package com.app.fortress.pin

/**
 * The digits of one PIN field, in a wipeable char buffer. Lives only inside [PinCapture]: the
 * digits never leave the SDK, only how many there are.
 */
internal class PinBuffer {

    private val buffer = CharArray(PinCapture.MAX_PIN_LENGTH)

    /** Digits entered (never which). */
    var length = 0
        private set

    fun append(c: Char): Boolean {
        if (length >= buffer.size) return false
        buffer[length++] = c
        return true
    }

    fun deleteLast(): Boolean {
        if (length == 0) return false
        buffer[--length] = ZERO
        return true
    }

    fun wipe() {
        buffer.fill(ZERO)
        length = 0
    }

    /** Constant-time comparison of two fields' digits. */
    fun contentEquals(other: PinBuffer): Boolean {
        if (length == 0 || length != other.length) return false
        var diff = 0
        for (i in 0 until length) diff = diff or (buffer[i].code xor other.buffer[i].code)
        return diff == 0
    }

    /** Hands the digits to the SDK's own encryption, then leaves them in place for the caller. */
    fun <T> withDigits(block: (CharArray, Int) -> T): T = block(buffer, length)

    private companion object {
        const val ZERO = '\u0000'
    }
}
