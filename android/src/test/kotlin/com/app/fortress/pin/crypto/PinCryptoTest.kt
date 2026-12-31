package com.app.fortress.pin.crypto

import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import org.bouncycastle.util.encoders.Hex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

class PinCryptoTest {

    @Test
    fun formatOneBlock_fourDigitPin_hasControlLengthPinThenDecimalFill() {
        val n = nibbles(PinCrypto.formatOneBlock("1234".toCharArray()))
        assertEquals(16, n.size)
        assertEquals(1, n[0])                                             // control nibble
        assertEquals(4, n[1])                                             // length nibble
        assertArrayEquals(intArrayOf(1, 2, 3, 4), n.copyOfRange(2, 6))    // PIN digits
        (6 until 16).forEach { assertTrue("fill must be 0-9", n[it] in 0..9) }
    }

    @Test
    fun formatOneBlock_twelveDigitPin_usesHexLengthNibbleAndDecimalFill() {
        val n = nibbles(PinCrypto.formatOneBlock("123456789012".toCharArray()))
        assertEquals(1, n[0])
        assertEquals(0xC, n[1])                                           // length 12 -> C
        assertArrayEquals(intArrayOf(1,2,3,4,5,6,7,8,9,0,1,2), n.copyOfRange(2, 14))
        (14 until 16).forEach { assertTrue("fill must be 0-9", n[it] in 0..9) }
    }

    @Test
    fun formatOneBlock_fillIsRandom_twoCallsDiffer() {
        assertFalse(
            "fill should be random, blocks must differ",
            PinCrypto.formatOneBlock("1234".toCharArray())
                .contentEquals(PinCrypto.formatOneBlock("1234".toCharArray())),
        )
    }

    @Test
    fun formatOneBlock_invalidPin_isRejected() {
        listOf("123", "1234567890123", "12a4").forEach { pin ->
            assertThrows(IllegalArgumentException::class.java) {
                PinCrypto.formatOneBlock(pin.toCharArray())
            }
        }
    }

    @Test
    fun newTransportKey_isSixteenBytes() {
        assertEquals(16, PinCrypto.newTransportKey().size)
    }

    @Test
    fun tripleDes_roundTrip_returnsOriginalBlock() {
        val tk = PinCrypto.newTransportKey()
        val block = PinCrypto.formatOneBlock("4321".toCharArray())

        assertArrayEquals(block, PinCrypto.decryptBlock(tk, PinCrypto.encryptBlock(tk, block)))
    }

    /** Expected value generated with `openssl enc -des-ede -nopad`, which is K1||K2||K1. */
    @Test
    fun encryptBlock_matchesOpenSslDoubleLengthKeyVector() {
        val tk = hex("0123456789ABCDEFFEDCBA9876543210")
        val block = hex("141234FFFFFFFFFF")
        val expected = hex("1E4205CF76FCDF5E")

        assertArrayEquals(expected, PinCrypto.encryptBlock(tk, block))
        assertArrayEquals(block, PinCrypto.decryptBlock(tk, expected))
    }

    @Test
    fun tripleDes_wrongSizedInputs_areRejected() {
        val tk = PinCrypto.newTransportKey()

        assertThrows(IllegalArgumentException::class.java) {
            PinCrypto.encryptBlock(tk.copyOf(8), ByteArray(8))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PinCrypto.encryptBlock(tk, ByteArray(16))
        }
    }

    @Test
    fun wrapTransportKey_decryptsWithPrivateKey() {
        val keyPair = KeyPairGenerator.getInstance("RSA")
            .apply { initialize(2048) }
            .generateKeyPair()
        val publicKey = keyPair.public as RSAPublicKey
        val pkcs1Der = org.bouncycastle.asn1.pkcs.RSAPublicKey(
            publicKey.modulus,
            publicKey.publicExponent,
        ).getEncoded("DER")
        val tk = PinCrypto.newTransportKey()

        val wrapped = PinCrypto.wrapTransportKey(tk, pkcs1Der)

        val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            keyPair.private,
            OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT),
        )
        assertArrayEquals(tk, cipher.doFinal(wrapped))
    }

    @Test
    fun recoverPinChars_fourDigitFormatOneBlock_roundTrips() {
        val tk = PinCrypto.newTransportKey()
        val encrypted = PinCrypto.encryptBlock(tk, PinCrypto.formatOneBlock("4321".toCharArray()))

        assertArrayEquals("4321".toCharArray(), PinCrypto.recoverPinChars(tk, encrypted))
    }

    @Test
    fun recoverPinChars_twelveDigitFormatOneBlock_roundTrips() {
        val tk = PinCrypto.newTransportKey()
        val encrypted = PinCrypto.encryptBlock(
            tk,
            PinCrypto.formatOneBlock("123456789012".toCharArray()),
        )

        assertArrayEquals("123456789012".toCharArray(), PinCrypto.recoverPinChars(tk, encrypted))
    }

    @Test
    fun recoverPinChars_ignoresFillNibbles() {
        val tk = PinCrypto.newTransportKey()
        val encrypted = PinCrypto.encryptBlock(tk, hex("1443219876543210"))

        assertArrayEquals("4321".toCharArray(), PinCrypto.recoverPinChars(tk, encrypted))
    }

    @Test
    fun recoverPinChars_firstNibbleNotOne_isRejected() {
        val tk = PinCrypto.newTransportKey()
        listOf("0443219876543210", "2443219876543210", "F443219876543210").forEach { block ->
            val encrypted = PinCrypto.encryptBlock(tk, hex(block))
            assertThrows(IllegalArgumentException::class.java) {
                PinCrypto.recoverPinChars(tk, encrypted)
            }
        }
    }

    @Test
    fun recoverPinChars_lengthOutOfRange_isRejected() {
        val tk = PinCrypto.newTransportKey()
        listOf("1312398765432101", "1D12345678901234").forEach { block ->
            val encrypted = PinCrypto.encryptBlock(tk, hex(block))
            assertThrows(IllegalArgumentException::class.java) {
                PinCrypto.recoverPinChars(tk, encrypted)
            }
        }
    }

    @Test
    fun recoverPinChars_nonDecimalDigit_isRejected() {
        val tk = PinCrypto.newTransportKey()
        val encrypted = PinCrypto.encryptBlock(tk, hex("14432A9876543210"))

        assertThrows(IllegalArgumentException::class.java) {
            PinCrypto.recoverPinChars(tk, encrypted)
        }
    }

    @Test
    fun recoverPinChars_wrongTransportKey_isRejectedOrDiffers() {
        val tk = PinCrypto.newTransportKey()
        val encrypted = PinCrypto.encryptBlock(tk, PinCrypto.formatOneBlock("4321".toCharArray()))
        val other = PinCrypto.newTransportKey()

        val recovered = runCatching { PinCrypto.recoverPinChars(other, encrypted) }.getOrNull()
        assertFalse(recovered != null && recovered.contentEquals("4321".toCharArray()))
    }

    @Test
    fun formatOneBlockChars_roundTripsThroughRecoverPinChars() {
        listOf("4821", "0000", "123456789012", "987654").forEach { digits ->
            val tk = PinCrypto.newTransportKey()
            val pin = digits.toCharArray()
            val block = PinCrypto.formatOneBlock(pin)

            val recovered = PinCrypto.recoverPinChars(tk, PinCrypto.encryptBlock(tk, block))

            assertArrayEquals(digits.toCharArray(), recovered)
            assertArrayEquals("the caller's PIN is left untouched", digits.toCharArray(), pin)
        }
    }

    @Test
    fun formatOneBlockChars_lengthOutOfRange_isRejected() {
        listOf("123", "1234567890123").forEach { digits ->
            assertThrows(IllegalArgumentException::class.java) {
                PinCrypto.formatOneBlock(digits.toCharArray())
            }
        }
    }

    @Test
    fun formatOneBlockChars_nonDecimal_isRejected() {
        listOf("12a4", "12 4", "1234\u0000", "١٢٣٤").forEach { digits ->
            assertThrows(IllegalArgumentException::class.java) {
                PinCrypto.formatOneBlock(digits.toCharArray())
            }
        }
    }

    /** No production path may take or return a PIN as a String, or expose a CharArray PIN. */
    @Test
    fun pinCrypto_hasNoStringPinPathAndHidesCharArrayPath() {
        val methods = PinCrypto::class.java.declaredMethods
            .filter { java.lang.reflect.Modifier.isPublic(it.modifiers) }
        val pinMethods =
            methods.filter { it.name.startsWith("formatOneBlock") || it.name.startsWith("recoverPin") }
        assertEquals("formatOneBlock and recoverPinChars only", 2, pinMethods.size)
        pinMethods
            .forEach { m ->
                assertFalse("${m.name} takes a String", m.parameterTypes.contains(String::class.java))
                assertTrue("${m.name} must be synthetic (hidden from Java)", m.isSynthetic)
            }
        methods.filter { !it.isSynthetic }
            .forEach { m ->
                assertFalse(
                    "${m.name} exposes a CharArray",
                    m.returnType == CharArray::class.java ||
                        m.parameterTypes.contains(CharArray::class.java),
                )
            }
    }

    private fun hex(value: String): ByteArray = Hex.decode(value)

    private fun nibbles(block: ByteArray): IntArray =
        IntArray(block.size * 2) { i ->
            val b = block[i / 2].toInt() and 0xFF
            if (i % 2 == 0) b ushr 4 else b and 0xF
        }
}
