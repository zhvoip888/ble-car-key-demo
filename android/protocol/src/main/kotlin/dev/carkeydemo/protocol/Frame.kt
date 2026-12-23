package dev.carkeydemo.protocol

/** Message types. See docs/protocol.md. */
enum class MessageType(val code: Int) {
    PAIR_COMMIT(0x01),
    PAIR_CAR(0x02),
    PAIR_REVEAL(0x03),
    PAIR_RESULT(0x04),
    HELLO(0x10),
    CHALLENGE(0x11),
    COMMAND(0x12),
    RESULT(0x13),
    ERROR(0x7F);

    companion object {
        fun of(code: Int): MessageType? = entries.firstOrNull { it.code == code }
    }
}

class ProtocolException(message: String) : Exception(message)

class Frame(val type: MessageType, val payload: ByteArray) {
    init {
        require(payload.size <= MAX_PAYLOAD) { "Payload too long: ${payload.size}" }
    }

    fun encode(): ByteArray =
        byteArrayOf(VERSION, type.code.toByte(), (payload.size shr 8).toByte(), payload.size.toByte()) + payload

    companion object {
        const val VERSION: Byte = 0x01
        const val HEADER_SIZE = 4
        const val MAX_PAYLOAD = 124
    }
}

/** Rebuilds frames from a byte stream that may split or merge them. */
class FrameReader {
    private var buffer = ByteArray(0)

    fun push(bytes: ByteArray): List<Frame> {
        buffer += bytes
        val frames = mutableListOf<Frame>()
        while (buffer.size >= Frame.HEADER_SIZE) {
            if (buffer[0] != Frame.VERSION) throw ProtocolException("Unsupported protocol version")
            val length = (buffer[2].toInt() and 0xFF shl 8) or (buffer[3].toInt() and 0xFF)
            if (length > Frame.MAX_PAYLOAD) throw ProtocolException("Frame too long: $length")
            val end = Frame.HEADER_SIZE + length
            if (buffer.size < end) break
            val code = buffer[1].toInt() and 0xFF
            val type = MessageType.of(code) ?: throw ProtocolException("Unknown message type $code")
            frames += Frame(type, buffer.copyOfRange(Frame.HEADER_SIZE, end))
            buffer = buffer.copyOfRange(end, buffer.size)
        }
        return frames
    }
}
