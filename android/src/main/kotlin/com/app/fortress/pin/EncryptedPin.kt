package com.app.fortress.pin

/**
 * The result of [PinCapture.encryptSet] / [PinCapture.encryptReset]: ciphertext only. Put these
 * values in the PIN request; only the HSM can unwrap the transport key and read the PIN.
 */
class EncryptedPin internal constructor(
    /** The one-time 3DES transport key, wrapped with the session's RSA key (RSA-OAEP SHA-256). */
    val wrappedTransportKeyBase64: String,
    /** The ISO 9564-1 Format 1 PIN block, encrypted under the transport key. */
    val pinBlockBase64: String,
)

/** The result of [PinCapture.encryptChange]: ciphertext only. */
class EncryptedPinChange internal constructor(
    val wrappedTransportKeyBase64: String,
    /** The current PIN's Format 1 block, encrypted under the transport key. */
    val oldPinBlockBase64: String,
    /** The new PIN's Format 1 block, encrypted under the same transport key. */
    val newPinBlockBase64: String,
)

/**
 * Why [PinCapture] could not encrypt. Carries only a code ([PinCapture.ERROR_FIELD_INCOMPLETE],
 * [PinCapture.ERROR_PIN_MISMATCH], [PinCapture.ERROR_PIN_SAME_AS_OLD],
 * [PinCapture.ERROR_INVALID_SESSION], [PinCapture.ERROR_INTERNAL]) and a fixed message: never a
 * digit, a key or session data.
 */
class PinCaptureException internal constructor(
    val errorCode: String,
    message: String,
) : Exception(message)
