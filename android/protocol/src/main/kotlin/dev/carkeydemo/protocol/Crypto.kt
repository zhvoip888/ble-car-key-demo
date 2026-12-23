package dev.carkeydemo.protocol

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

/** Hash inputs, signature inputs and P-256 encodings from docs/protocol.md. */
object Crypto {
    const val PUBLIC_KEY_SIZE = 65
    const val SIGNATURE_SIZE = 64
    const val NONCE_SIZE = 16
    const val ID_SIZE = 8
    const val HASH_SIZE = 32
    const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
    private const val COORDINATE_SIZE = 32

    fun keyId(publicKey: ByteArray): ByteArray = sha256(publicKey).copyOf(ID_SIZE)

    fun commitment(phonePublicKey: ByteArray, phoneNonce: ByteArray): ByteArray =
        sha256("BCK1-commit".toByteArray() + phonePublicKey + phoneNonce)

    /** The 6-digit code that the user compares on both devices. */
    fun pairingCode(
        phonePublicKey: ByteArray,
        carPublicKey: ByteArray,
        phoneNonce: ByteArray,
        carNonce: ByteArray,
    ): String {
        val hash = sha256("BCK1-sas".toByteArray() + phonePublicKey + carPublicKey + phoneNonce + carNonce)
        val number = BigInteger(1, hash.copyOf(4)).toLong() % 1_000_000
        return number.toString().padStart(6, '0')
    }

    fun challengeMessage(keyId: ByteArray, phoneNonce: ByteArray, carNonce: ByteArray): ByteArray =
        "BCK1-car".toByteArray() + keyId + phoneNonce + carNonce

    fun commandMessage(
        action: Action,
        keyId: ByteArray,
        carId: ByteArray,
        phoneNonce: ByteArray,
        carNonce: ByteArray,
    ): ByteArray = "BCK1-cmd".toByteArray() + action.code + keyId + carId + phoneNonce + carNonce

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        try {
            Signature.getInstance(SIGNATURE_ALGORITHM).run {
                initVerify(decodePublicKey(publicKey))
                update(message)
                verify(rawToDer(signature))
            }
        } catch (_: GeneralSecurityException) {
            false
        }

    fun encodePublicKey(key: PublicKey): ByteArray {
        val point = (key as ECPublicKey).w
        return byteArrayOf(0x04) + point.affineX.toFixedBytes() + point.affineY.toFixedBytes()
    }

    fun decodePublicKey(encoded: ByteArray): PublicKey {
        require(encoded.size == PUBLIC_KEY_SIZE && encoded[0] == 0x04.toByte()) { "Not an uncompressed P-256 key" }
        val curve = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        val x = BigInteger(1, encoded.copyOfRange(1, 1 + COORDINATE_SIZE))
        val y = BigInteger(1, encoded.copyOfRange(1 + COORDINATE_SIZE, PUBLIC_KEY_SIZE))
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), curve))
    }

    /** Java uses ASN.1 DER signatures; the protocol uses the fixed-size r || s form. */
    fun derToRaw(der: ByteArray): ByteArray {
        // SEQUENCE { INTEGER r, INTEGER s }. For P-256 every length fits in one byte.
        fun fail(): Nothing = throw ProtocolException("Malformed DER signature")
        if (der.size < 8 || der[0] != 0x30.toByte() || der[1].toInt() != der.size - 2) fail()
        var pos = 2
        fun integer(): ByteArray {
            if (pos + 2 > der.size || der[pos] != 0x02.toByte()) fail()
            val length = der[pos + 1].toInt()
            val start = pos + 2
            if (length < 1 || start + length > der.size) fail()
            pos = start + length
            return BigInteger(1, der.copyOfRange(start, pos)).toFixedBytes()
        }
        val raw = integer() + integer()
        if (pos != der.size) fail()
        return raw
    }

    fun rawToDer(raw: ByteArray): ByteArray {
        require(raw.size == SIGNATURE_SIZE)
        fun integer(from: Int): ByteArray {
            val value = BigInteger(1, raw.copyOfRange(from, from + COORDINATE_SIZE)).toByteArray()
            return byteArrayOf(0x02, value.size.toByte()) + value
        }
        val body = integer(0) + integer(COORDINATE_SIZE)
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun BigInteger.toFixedBytes(): ByteArray {
        val bytes = toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        if (bytes.size > COORDINATE_SIZE) throw ProtocolException("Number too large for P-256")
        return ByteArray(COORDINATE_SIZE - bytes.size) + bytes
    }
}
