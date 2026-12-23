package dev.carkeydemo.protocol

enum class Action(val code: Byte) { UNLOCK(0x01), LOCK(0x02) }

enum class Status(val code: Int, val text: String) {
    OK(0x00, "OK"),
    BAD_FRAME(0x01, "malformed or unexpected message"),
    PAIRING_CLOSED(0x02, "pairing is not open on the car"),
    UNKNOWN_KEY(0x03, "unknown key"),
    NO_CHALLENGE(0x04, "no active challenge"),
    AUTH_FAILED(0x05, "signature check failed"),
    EXPIRED(0x06, "expired"),
    STORE_FULL(0x07, "no free key slot on the car"),
    INTERNAL(0x08, "internal error on the car");

    companion object {
        fun of(code: Byte): Status =
            entries.firstOrNull { it.code == (code.toInt() and 0xFF) }
                ?: throw ProtocolException("Unknown status $code")
    }
}

class PairCar(val carPublicKey: ByteArray, val carNonce: ByteArray)

class Challenge(val carNonce: ByteArray, val signature: ByteArray)

class Result(val status: Status, val locked: Boolean)

/** Builds requests and parses replies. */
object Messages {
    fun pairCommit(commitment: ByteArray): Frame {
        require(commitment.size == Crypto.HASH_SIZE)
        return Frame(MessageType.PAIR_COMMIT, commitment)
    }

    fun pairReveal(phonePublicKey: ByteArray, phoneNonce: ByteArray) =
        Frame(MessageType.PAIR_REVEAL, phonePublicKey + phoneNonce)

    fun hello(keyId: ByteArray, phoneNonce: ByteArray) = Frame(MessageType.HELLO, keyId + phoneNonce)

    fun command(action: Action, signature: ByteArray): Frame {
        require(signature.size == Crypto.SIGNATURE_SIZE)
        return Frame(MessageType.COMMAND, byteArrayOf(action.code) + signature)
    }

    fun parsePairCar(frame: Frame): PairCar {
        val p = frame.expect(MessageType.PAIR_CAR, Crypto.PUBLIC_KEY_SIZE + Crypto.NONCE_SIZE)
        return PairCar(
            p.copyOfRange(0, Crypto.PUBLIC_KEY_SIZE),
            p.copyOfRange(Crypto.PUBLIC_KEY_SIZE, p.size),
        )
    }

    fun parsePairResult(frame: Frame): Status =
        Status.of(frame.expect(MessageType.PAIR_RESULT, 1 + Crypto.ID_SIZE)[0])

    fun parseChallenge(frame: Frame): Challenge {
        val p = frame.expect(MessageType.CHALLENGE, Crypto.NONCE_SIZE + Crypto.SIGNATURE_SIZE)
        return Challenge(p.copyOfRange(0, Crypto.NONCE_SIZE), p.copyOfRange(Crypto.NONCE_SIZE, p.size))
    }

    fun parseResult(frame: Frame): Result {
        val p = frame.expect(MessageType.RESULT, 2)
        return Result(Status.of(p[0]), locked = p[1].toInt() != 0)
    }

    private fun Frame.expect(expected: MessageType, size: Int): ByteArray {
        if (type == MessageType.ERROR && payload.size == 1) {
            throw ProtocolException("Car: ${Status.of(payload[0]).text}")
        }
        if (type != expected) throw ProtocolException("Expected $expected, received $type")
        if (payload.size != size) throw ProtocolException("$type has ${payload.size} bytes, expected $size")
        return payload
    }
}
