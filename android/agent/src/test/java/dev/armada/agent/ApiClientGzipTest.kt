package dev.armada.agent

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.net.ServerSocket
import java.util.zip.GZIPInputStream
import kotlin.concurrent.thread

class ApiClientGzipTest {
    private lateinit var server: ServerSocket
    private val encodings = mutableListOf<String>()
    @Volatile private var offer = true
    @Volatile private var refuseGzip = false

    /** A one-request-per-connection HTTP server, enough for ApiClient.post. */
    @Before
    fun start() {
        ApiClient.gzipAccepted = false
        server = ServerSocket(0)
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val sock = runCatching { server.accept() }.getOrNull() ?: break
                sock.use { s ->
                    val input = DataInputStream(s.getInputStream())
                    val headers = mutableMapOf<String, String>()
                    var line = readLine(input)
                    while (true) {
                        line = readLine(input)
                        if (line.isEmpty()) break
                        val i = line.indexOf(':')
                        headers[line.substring(0, i).trim().lowercase()] = line.substring(i + 1).trim()
                    }
                    val body = ByteArray(headers["content-length"]?.toInt() ?: 0).also { input.readFully(it) }
                    val enc = headers["content-encoding"] ?: ""
                    synchronized(encodings) { encodings.add(enc) }
                    val (status, text) = when {
                        enc == "gzip" && refuseGzip -> 400 to "{\"error\":\"invalid JSON\"}"
                        else -> {
                            val raw = if (enc == "gzip") GZIPInputStream(ByteArrayInputStream(body)).readBytes() else body
                            if (JSONObject(String(raw)).optString("pad").startsWith("xxxx")) 200 to "{}" else 400 to "{\"error\":\"bad body\"}"
                        }
                    }
                    val extra = if (offer) "X-Armada-Accept-Encoding: gzip\r\n" else ""
                    val out = text.toByteArray()
                    s.getOutputStream().write(("HTTP/1.1 $status X\r\nContent-Type: application/json\r\n${extra}Content-Length: ${out.size}\r\nConnection: close\r\n\r\n").toByteArray() + out)
                }
            }
        }
    }

    private fun readLine(input: DataInputStream): String {
        val sb = StringBuilder()
        while (true) {
            val c = input.read()
            if (c == -1 || c == '\n'.code) break
            if (c != '\r'.code) sb.append(c.toChar())
        }
        return sb.toString()
    }

    @After
    fun stop() = server.close()

    private fun client() = ApiClient("http://127.0.0.1:${server.localPort}") { "key" }

    @Test
    fun compressesOnceTheServerSaysSoAndFallsBack() {
        val big = JSONObject().put("pad", "x".repeat(2000))
        val small = JSONObject().put("pad", "xxxx")
        client().post("/x", big)   // plain: not told yet
        client().post("/x", big)   // compressed
        client().post("/x", small) // too small
        assertEquals(listOf("", "gzip", ""), synchronized(encodings) { encodings.toList() })

        // The server stops accepting it: resend plain, then stay plain.
        synchronized(encodings) { encodings.clear() }
        refuseGzip = true; offer = false
        client().post("/x", big)
        client().post("/x", big)
        assertEquals(listOf("gzip", "", ""), synchronized(encodings) { encodings.toList() })
    }
}
