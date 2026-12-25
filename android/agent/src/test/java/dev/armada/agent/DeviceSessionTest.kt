package dev.armada.agent

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.DataInputStream
import java.net.ServerSocket
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlin.concurrent.thread

/** DeviceSession and ApiClient against a small server that checks the signatures as the real one does. */
class DeviceSessionTest {
    private class Key(var pair: KeyPair? = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }) : DeviceSigner {
        var broken = false
        var signed = 0
        override val holder = "TEE"
        override val publicKey get() = pair?.let { Base64.getEncoder().encodeToString(it.public.encoded) }
        override fun sign(data: ByteArray): ByteArray {
            if (broken) error("keystore is locked")
            signed++
            return Signature.getInstance("SHA256withECDSA").run { initSign(pair!!.private); update(data); sign() }
        }
    }

    private lateinit var server: ServerSocket
    private val requests = mutableListOf<String>()
    private val failures = mutableListOf<String>()
    @Volatile private var bound = ""
    @Volatile private var known = true
    @Volatile private var sessionNo = 0
    @Volatile private var valid = ""
    private var clock = 0L

    @Before
    fun start() {
        ApiClient.gzipAccepted = false
        server = ServerSocket(0)
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val sock = runCatching { server.accept() }.getOrNull() ?: break
                sock.use { s ->
                    val input = DataInputStream(s.getInputStream())
                    val line = readLine(input).split(" ")
                    val headers = mutableMapOf<String, String>()
                    while (true) {
                        val h = readLine(input)
                        if (h.isEmpty()) break
                        headers[h.substringBefore(':').trim().lowercase()] = h.substringAfter(':').trim()
                    }
                    val body = ByteArray(headers["content-length"]?.toInt() ?: 0).also { input.readFully(it) }
                    val (status, text) = answer(line[0], line[1], headers, String(body))
                    val proof = if (status == 401) "X-Armada-Proof: required\r\n" else ""
                    val out = text.toByteArray()
                    s.getOutputStream().write(("HTTP/1.1 $status X\r\n${proof}Content-Length: ${out.size}\r\nConnection: close\r\n\r\n").toByteArray() + out)
                }
            }
        }
    }

    @Synchronized
    private fun answer(method: String, path: String, headers: Map<String, String>, body: String): Pair<Int, String> {
        val session = headers["x-armada-session"] ?: ""
        requests.add("$method $path${if (session != "") " $session" else ""}")
        if (headers["authorization"] != "Bearer key") return 403 to "{}"
        fun signed(key: String, input: String) = Signature.getInstance("SHA256withECDSA").run {
            initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(key))))
            update(input.toByteArray())
            verify(Base64.getDecoder().decode(JSONObject(body).getString("signature")))
        }
        fun newSession(): Pair<Int, String> {
            valid = "s${++sessionNo}"
            return 200 to """{"session":"$valid","expires_in":3600}"""
        }
        return when ("$method $path") {
            "GET /api/v1/agent/session" -> if (known) 200 to """{"challenge":"c1","public_key":"$bound"}""" else 404 to "{}"
            "PUT /api/v1/agent/hardware-key" -> {
                val key = JSONObject(body).getString("public_key")
                if (!signed(key, "armada-device-bind-v1\ndev_1\nc1\n$key\n")) return 403 to "{}"
                bound = key
                newSession()
            }
            "POST /api/v1/agent/session" -> {
                val f = JSONObject(body).optString("failure")
                if (f != "") { failures.add(f); return 401 to "{}" }
                if (signed(bound, "armada-device-session-v1\ndev_1\nc1\n")) newSession() else 401 to "{}"
            }
            else -> if (bound == "" || session == valid) 200 to """{"echo":"${body.length}"}""" else 401 to """{"error":"no session"}"""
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

    private fun took(): List<String> = synchronized(this) { requests.toList().also { requests.clear() } }

    private fun session(key: DeviceSigner) = DeviceSession({ "dev_1" }, key, {}, { clock })
    private fun client(s: DeviceSession) = ApiClient("http://127.0.0.1:${server.localPort}", s) { "key" }

    @Test
    fun bindsOnceAndRenews() {
        val key = Key()
        val s = session(key)
        val body = JSONObject().put("a", "b")
        client(s).post("/x", body)
        client(s).get("/y")
        assertEquals(listOf("GET /api/v1/agent/session", "PUT /api/v1/agent/hardware-key", "POST /x s1", "GET /y s1"), took())
        assertEquals(key.publicKey, bound)
        clock += 3_600_000L * 4 / 5
        client(s).get("/y")
        assertEquals(listOf("GET /api/v1/agent/session", "POST /api/v1/agent/session", "GET /y s2"), took())
        // The server doesn't take it any more: a new one, and the request again with its body.
        valid = "gone"
        assertEquals("9", client(s).post("/x", body).getString("echo"))
        assertEquals(listOf("POST /x s2", "GET /api/v1/agent/session", "POST /api/v1/agent/session", "POST /x s3"), took())
        // A request without the device key doesn't prove anything.
        runCatching { client(s).post("/enroll", body, auth = false) }
        assertEquals(listOf("POST /enroll"), took())
    }

    @Test
    fun aCopyGetsNothing() {
        client(session(Key())).get("/y")
        took()
        for (copy in listOf(Key(), Key(null))) { // a phone with another key, and one without
            val s = session(copy)
            assertThrows(HardwareKeyException::class.java) { client(s).get("/y") }
            assertThrows(HardwareKeyException::class.java) { client(s).get("/y") } // not asked again at once
            assertEquals(listOf("GET /api/v1/agent/session", "POST /api/v1/agent/session"), took())
            assertEquals(0, copy.signed)
            assertTrue(failures.removeAt(0).contains("another"))
        }
    }

    @Test
    fun recoversWhenTheKeyDoes() {
        val key = Key()
        val s = session(key)
        client(s).get("/y")
        clock += 3_600_000
        key.broken = true
        assertThrows(HardwareKeyException::class.java) { client(s).get("/y") }
        assertTrue(failures.single().contains("keystore is locked"))
        key.broken = false
        clock += 30_000
        client(s).get("/y")
    }

    @Test
    fun worksWithoutBinding() {
        known = false // an older server
        val s = session(Key())
        client(s).get("/y")
        client(s).get("/y")
        assertEquals(listOf("GET /api/v1/agent/session", "GET /y", "GET /y"), took())
        assertNull(s.current(client(s)))
        known = true // a device whose key can't be used, not bound yet
        client(session(Key().apply { broken = true })).get("/y")
        assertEquals(listOf("GET /api/v1/agent/session", "GET /y"), took())
        assertEquals("", bound)
    }
}
