package dev.carkeydemo.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class FrameTest {
    @Test
    fun `encodes header with big-endian length`() {
        val frame = Frame(MessageType.RESULT, byteArrayOf(0, 1))
        assertArrayEquals(byteArrayOf(1, 0x13, 0, 2, 0, 1), frame.encode())
    }

    @Test
    fun `reassembles a frame that arrives one byte at a time`() {
        val reader = FrameReader()
        val frames = Frame(MessageType.RESULT, byteArrayOf(0, 1)).encode().flatMap { reader.push(byteArrayOf(it)) }
        assertEquals(1, frames.size)
        assertArrayEquals(byteArrayOf(0, 1), frames[0].payload)
    }

    @Test
    fun `splits two frames that arrive together`() {
        val bytes = Frame(MessageType.ERROR, byteArrayOf(3)).encode() + Frame(MessageType.RESULT, byteArrayOf(0, 0)).encode()
        assertEquals(listOf(MessageType.ERROR, MessageType.RESULT), FrameReader().push(bytes).map { it.type })
    }

    @Test
    fun `rejects bad version, type and length`() {
        for (bytes in listOf(byteArrayOf(2, 0x13, 0, 0), byteArrayOf(1, 0x55, 0, 0), byteArrayOf(1, 0x13, 1, 0))) {
            assertThrows(ProtocolException::class.java) { FrameReader().push(bytes) }
        }
    }

    @Test
    fun `reports an error frame from the car in plain words`() {
        val error = assertThrows(ProtocolException::class.java) {
            Messages.parseChallenge(Frame(MessageType.ERROR, byteArrayOf(3)))
        }
        assertEquals("Car: unknown key", error.message)
    }

    @Test
    fun `describes a truncated frame without failing`() {
        assertEquals("malformed payload", Frame(MessageType.CHALLENGE, byteArrayOf(1)).describe().single().first)
    }
}
