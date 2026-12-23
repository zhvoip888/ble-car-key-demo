package dev.carkeydemo.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class CryptoTest {
    private fun sequence(start: Int, size: Int) = ByteArray(size) { (start + it).toByte() }

    private val phoneKey = byteArrayOf(4) + sequence(0x10, 64)
    private val carKey = byteArrayOf(4) + sequence(0x80, 64)
    private val phoneNonce = sequence(0x00, 16)
    private val carNonce = sequence(0xF0, 16)

    private fun newKeyPair() =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** Same values as docs/vectors.json and the firmware tests. */
    @Test
    fun `matches the known answers`() {
        assertEquals("61e02190f4554ab4", Crypto.keyId(phoneKey).toHex())
        assertEquals("5fb63b9aa70e0b9f", Crypto.keyId(carKey).toHex())
        assertEquals(
            "7d3d33c0018372d093f75deeca75beb11e58d90c5cf9de2ffb6428bfb42bca53",
            Crypto.commitment(phoneKey, phoneNonce).toHex(),
        )
        assertEquals("572346", Crypto.pairingCode(phoneKey, carKey, phoneNonce, carNonce))
    }

    @Test
    fun `public key survives encoding`() {
        repeat(50) {
            val key = newKeyPair().public
            val encoded = Crypto.encodePublicKey(key)
            assertEquals(Crypto.PUBLIC_KEY_SIZE, encoded.size)
            assertArrayEquals(encoded, Crypto.encodePublicKey(Crypto.decodePublicKey(encoded)))
        }
    }

    @Test
    fun `raw signatures verify, and changes are detected`() {
        val pair = newKeyPair()
        val publicKey = Crypto.encodePublicKey(pair.public)
        // Repeated because r and s sometimes need padding.
        repeat(300) { i ->
            val message = "message $i".toByteArray()
            val der = Signature.getInstance(Crypto.SIGNATURE_ALGORITHM).run {
                initSign(pair.private)
                update(message)
                sign()
            }
            val raw = Crypto.derToRaw(der)
            assertEquals(Crypto.SIGNATURE_SIZE, raw.size)
            assertTrue(Crypto.verify(publicKey, message, raw))
            assertFalse(Crypto.verify(publicKey, message + 0, raw))
        }
    }

    @Test
    fun `command signature input depends on the action`() {
        val id = Crypto.keyId(phoneKey)
        val carId = Crypto.keyId(carKey)
        val unlock = Crypto.commandMessage(Action.UNLOCK, id, carId, phoneNonce, carNonce)
        val lock = Crypto.commandMessage(Action.LOCK, id, carId, phoneNonce, carNonce)
        assertEquals(57, unlock.size)
        assertFalse(unlock.contentEquals(lock))
    }
}
