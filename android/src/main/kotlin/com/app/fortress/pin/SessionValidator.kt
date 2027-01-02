package com.app.fortress.pin

import android.util.Base64
import com.app.fortress.pin.crypto.PinCrypto

/**
 * Checks the session's RSA public key before any PIN is encrypted. Returns a plain yes/no and never
 * reports what the key contained: session values are never logged or echoed.
 */
internal object SessionValidator {

    /** The session key must be at least this strong. */
    const val MIN_RSA_MODULUS_BITS = 2048

    /** Same decoding and parsing as the encryption: Android Base64, then PinCrypto. */
    internal fun hasStrongRsaKey(publicKeyBase64: String): Boolean =
        try {
            publicKeyBase64.isNotBlank() &&
                PinCrypto.parseRsaPublicKey(Base64.decode(publicKeyBase64, Base64.DEFAULT))
                    .modulus.bitLength() >= MIN_RSA_MODULUS_BITS
        } catch (_: Exception) {
            // Never pass the exception on: parser messages can quote the input.
            false
        }
}
