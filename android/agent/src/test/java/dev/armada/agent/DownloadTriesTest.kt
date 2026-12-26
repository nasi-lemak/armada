package dev.armada.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class DownloadTriesTest {
    private val cut = IOException("unexpected end of stream")

    @Test
    fun aCutConnectionIsNoVerdict() {
        val t = DownloadTries()
        // Slow but getting there: never fails, however often it is cut off.
        for (i in 1..50) {
            val (status, msg) = t.failed("dep", cut, i * 10L, 1000)
            assertEquals("downloading", status)
            assertTrue(msg, msg.contains("interrupted at $i%"))
        }
        // A sign-in page's or a proxy's refusal isn't the server's.
        assertEquals("downloading", t.failed("other", ApiException(403, "no"), 0, 1000).first)
        assertEquals("downloading", t.failed("other", ApiException(503, "busy", server = true), 0, 1000).first)
    }

    @Test
    fun gettingNowhereEndsInFailure() {
        val t = DownloadTries()
        for (i in 1 until DownloadTries.MAX) assertEquals("downloading", t.failed("dep", cut, 0, 1000).first)
        val (status, msg) = t.failed("dep", cut, 0, 1000)
        assertEquals("failed", status)
        assertTrue(msg, msg.contains("10 tries"))
        assertEquals("downloading", t.failed("dep", cut, 0, 1000).first) // counted afresh
    }

    @Test
    fun theServersRefusalAndAWrongFileAreVerdicts() {
        val t = DownloadTries()
        assertEquals("failed", t.failed("dep", ApiException(404, "no such release", server = true), 0, 1000).first)
        assertEquals("failed", t.failed("dep", IllegalStateException("bad signature"), 0, 1000).first)
        val wrong = WrongFileException("download checksum mismatch")
        assertEquals("downloading", t.failed("dep", wrong, 0, 1000).first)
        assertEquals("failed", t.failed("dep", wrong, 0, 1000).first)
    }
}
