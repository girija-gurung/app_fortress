package com.app.fortress.pin.crypto

import java.math.BigInteger
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * PIN cryptography matching the backend/HSM. Pure JVM: works on raw bytes only, so any Base64
 * encoding belongs at the caller's boundary.
 */
internal object PinCrypto {

    private const val TRANSPORT_KEY_BYTES = 16
    private const val BLOCK_BYTES = 8
    private const val BLOCK_NIBBLES = BLOCK_BYTES * 2
    private const val MIN_PIN_LENGTH = 4
    private const val MAX_PIN_LENGTH = 12
    private const val FORMAT_1 = 1

    private const val TRIPLE_DES_TRANSFORMATION = "DESede/ECB/NoPadding"
    private const val RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"

    /** DER of the X.509 AlgorithmIdentifier for RSA: OID 1.2.840.113549.1.1.1 and NULL. */
    private val RSA_ALGORITHM_IDENTIFIER = byteArrayOf(
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(),
        0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
    )
    private const val DER_SEQUENCE = 0x30
    private const val DER_BIT_STRING = 0x03

    private val secureRandom = SecureRandom()

    /** Returns a random double-length (16-byte) 3DES transport key. */
    @JvmSynthetic
    fun newTransportKey(): ByteArray =
        ByteArray(TRANSPORT_KEY_BYTES).also(secureRandom::nextBytes)

    /**
     * Builds the PAN-free ISO 9564-1 Format-1 block for [pin] with random decimal fill: nibble 0
     * is 1, nibble 1 the length, then the digits, then the fill. The nibbles are packed straight
     * from [pin] into the 8-byte block, so no String ever holds the digits.
     *
     * [pin] stays owned by the caller, which must zero-fill it; so must the returned block once it
     * has been encrypted.
     */
    @JvmSynthetic // with internal: only the SDK's own entry path may build a block
    internal fun formatOneBlock(pin: CharArray): ByteArray {
        require(pin.size in MIN_PIN_LENGTH..MAX_PIN_LENGTH) { "PIN must be 4 to 12 digits" }
        for (c in pin) require(c in '0'..'9') { "PIN must contain only digits" }
        val block = ByteArray(BLOCK_BYTES)
        fun put(index: Int, nibble: Int) {
            val i = index / 2
            block[i] = if (index % 2 == 0) {
                (block[i].toInt() and 0x0F or (nibble shl 4)).toByte()
            } else {
                (block[i].toInt() and 0xF0 or nibble).toByte()
            }
        }
        put(0, FORMAT_1)
        put(1, pin.size)
        for (i in pin.indices) put(2 + i, pin[i] - '0')
        for (n in 2 + pin.size until BLOCK_NIBBLES) put(n, secureRandom.nextInt(10))
        return block
    }

    /** Encrypts one 8-byte [block] under the transport key [tk]. */
    @JvmSynthetic
    fun encryptBlock(tk: ByteArray, block: ByteArray): ByteArray =
        tripleDes(Cipher.ENCRYPT_MODE, tk, block)

    /** Decrypts one 8-byte block [enc] under the transport key [tk]. */
    @JvmSynthetic
    fun decryptBlock(tk: ByteArray, enc: ByteArray): ByteArray =
        tripleDes(Cipher.DECRYPT_MODE, tk, enc)

    /** Encrypts [tk] with the server's RSA public key, given as PKCS#1 RSAPublicKey DER. */
    @JvmSynthetic
    fun wrapTransportKey(tk: ByteArray, rsaPublicKeyDer: ByteArray): ByteArray {
        val publicKey = parseRsaPublicKey(rsaPublicKeyDer)
        val cipher = Cipher.getInstance(RSA_TRANSFORMATION)
        // Explicit: the transformation alone defaults MGF1 to SHA-1, which the HSM rejects (GJ27).
        val oaep = OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT,
        )
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaep)
        return cipher.doFinal(tk)
    }

    /**
     * Parses a PKCS#1 RSAPublicKey DER, as the backend sends it. Also used by the session
     * pre-check, so both accept exactly the same keys.
     *
     * @throws IllegalArgumentException or java.security.GeneralSecurityException if it is not one.
     */
    @JvmSynthetic
    fun parseRsaPublicKey(rsaPublicKeyDer: ByteArray): RSAPublicKey {
        // KeyFactory only reads X.509 keys, which hold the PKCS#1 key in a BIT STRING (the leading
        // 0 is its count of unused bits). Wrapping it here leaves the parsing to the platform.
        val bitString = der(DER_BIT_STRING, byteArrayOf(0) + rsaPublicKeyDer)
        val x509 = der(DER_SEQUENCE, RSA_ALGORITHM_IDENTIFIER + bitString)
        return KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(x509))
            as RSAPublicKey
    }

    /** Encodes one DER value: tag, length (short form below 128, else long form), content. */
    private fun der(tag: Int, content: ByteArray): ByteArray {
        val size = content.size
        val length = if (size < 0x80) {
            byteArrayOf(size.toByte())
        } else {
            val bytes = BigInteger.valueOf(size.toLong()).toByteArray().dropWhile { it == 0.toByte() }
            byteArrayOf((0x80 or bytes.size).toByte()) + bytes
        }
        return byteArrayOf(tag.toByte()) + length + content
    }

    /**
     * Recovers the PIN from a PAN-free ISO 9564-1 Format-1 block encrypted under [tk] (the inverse
     * of [formatOneBlock]; the fill nibbles are random and ignored), as a [CharArray] the caller
     * owns and MUST zero-fill when done. Every intermediate buffer holding PIN material is
     * zero-filled here. Internal: there is deliberately no String variant, and integrators display
     * a PIN only through [com.app.fortress.pin.ui.SecurePinView].
     *
     * @throws IllegalArgumentException if the decrypted block is not a valid Format-1 PIN block,
     * which is what a wrong key or corrupted block produces.
     */
    @JvmSynthetic // with internal: hidden from Kotlin and Java callers outside the SDK
    internal fun recoverPinChars(tk: ByteArray, format1BlockUnderTk: ByteArray): CharArray {
        val pinBlock = decryptBlock(tk, format1BlockUnderTk)
        try {
            fun nibble(index: Int): Int {
                val b = pinBlock[index / 2].toInt()
                return if (index % 2 == 0) (b shr 4) and 0xF else b and 0xF
            }

            val format = nibble(0)
            val pinLength = nibble(1)
            require(format == FORMAT_1 && pinLength in MIN_PIN_LENGTH..MAX_PIN_LENGTH) {
                "Not a valid Format-1 PIN block"
            }
            val digits = CharArray(pinLength)
            for (i in 0 until pinLength) {
                val d = nibble(2 + i)
                if (d > 9) {
                    digits.fill('\u0000')
                    throw IllegalArgumentException("Not a valid Format-1 PIN block")
                }
                digits[i] = '0' + d
            }
            return digits
        } finally {
            pinBlock.fill(0)
        }
    }

    private fun tripleDes(mode: Int, tk: ByteArray, block: ByteArray): ByteArray {
        require(block.size == BLOCK_BYTES) { "3DES block must be 8 bytes" }
        require(tk.size == TRANSPORT_KEY_BYTES) { "Transport key must be 16 bytes" }
        // Expand the double-length key to K1||K2||K1. SecretKeySpec keeps its own copy,
        // so this one is zero-filled as soon as the cipher is initialised.
        val expanded = tk.copyOf(24)
        tk.copyInto(expanded, destinationOffset = 16, startIndex = 0, endIndex = 8)
        try {
            val cipher = Cipher.getInstance(TRIPLE_DES_TRANSFORMATION)
            cipher.init(mode, SecretKeySpec(expanded, "DESede"))
            return cipher.doFinal(block)
        } finally {
            expanded.fill(0)
        }
    }
}
