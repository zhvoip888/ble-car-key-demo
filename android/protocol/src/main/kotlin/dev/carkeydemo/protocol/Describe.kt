package dev.carkeydemo.protocol

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

/** Named fields of a frame, for the protocol log. */
fun Frame.describe(): List<Pair<String, String>> {
    fun hex(from: Int, size: Int) = payload.copyOfRange(from, from + size).toHex()
    fun status(code: Byte) = runCatching { Status.of(code).text }.getOrDefault("unknown ($code)")

    return try {
        when (type) {
            MessageType.PAIR_COMMIT -> listOf("commitment" to hex(0, 32))
            MessageType.PAIR_CAR -> listOf("car public key" to hex(0, 65), "car nonce" to hex(65, 16))
            MessageType.PAIR_REVEAL -> listOf("phone public key" to hex(0, 65), "phone nonce" to hex(65, 16))
            MessageType.PAIR_RESULT -> listOf("status" to status(payload[0]), "key ID" to hex(1, 8))
            MessageType.HELLO -> listOf("key ID" to hex(0, 8), "phone nonce" to hex(8, 16))
            MessageType.CHALLENGE -> listOf("car nonce" to hex(0, 16), "car signature" to hex(16, 64))
            MessageType.COMMAND -> listOf(
                "action" to (Action.entries.firstOrNull { it.code == payload[0] }?.name?.lowercase() ?: "unknown"),
                "phone signature" to hex(1, 64),
            )
            MessageType.RESULT -> listOf(
                "status" to status(payload[0]),
                "doors" to if (payload[1].toInt() == 0) "unlocked" else "locked",
            )
            MessageType.ERROR -> listOf("status" to status(payload[0]))
        }
    } catch (_: IndexOutOfBoundsException) {
        listOf("malformed payload" to payload.toHex())
    }
}
