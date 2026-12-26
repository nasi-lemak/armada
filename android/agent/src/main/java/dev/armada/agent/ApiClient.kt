package dev.armada.agent

import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.GZIPOutputStream

class ApiException(
    val status: Int,
    message: String,
    /** What the server wants besides the device key: "required" (the hardware key), "bind" or "". */
    val proof: String = "",
    /**
     * Armada itself answered. Its errors are JSON; a proxy's, a firewall's or
     * a sign-in page's are not, and say nothing about the request.
     */
    val server: Boolean = false,
) : Exception(message) {
    /**
     * The server turned this request down for what it is: sending it again
     * would get the same answer. A server that is busy, in trouble, or
     * refuses the device for now (401, 403) hasn't.
     */
    val refused: Boolean get() = server && status in setOf(400, 404, 409, 410, 413, 422)
}

/**
 * Minimal JSON-over-HTTPS client for the Armada agent protocol. With
 * [sessions], requests with the device key carry the session that proves
 * this device holds its hardware key.
 */
class ApiClient(private val baseUrl: String, private val sessions: DeviceSession? = null, private val deviceKey: () -> String?) {
    /** Sends the device key alone: the requests that get a session. */
    private val bare by lazy { ApiClient(baseUrl, null, deviceKey) }

    fun post(path: String, body: JSONObject?, auth: Boolean = true): JSONObject {
        val raw = (body ?: JSONObject()).toString().toByteArray()
        val compress = gzipAccepted && raw.size >= GZIP_MIN_BODY
        val conn = send("POST", path, raw, auth, compress)
        if (compress && (conn.responseCode == 400 || conn.responseCode == 415)) {
            // The server took that back (an older version restored): send it
            // plain, and keep sending plain until it says otherwise.
            gzipAccepted = false
            conn.errorStream?.close()
            return readJson(send("POST", path, raw, auth, false))
        }
        return readJson(conn)
    }

    fun put(path: String, body: JSONObject): JSONObject = readJson(send("PUT", path, body.toString().toByteArray(), auth = true, compress = false))

    /**
     * Makes a request with the current session, and again with a new one if
     * the server didn't take it (the device slept, the server's keys changed).
     */
    private fun proved(auth: Boolean, request: (session: String?) -> HttpURLConnection): HttpURLConnection {
        val session = (if (auth) sessions?.current(bare) else null) ?: return request(null)
        val conn = request(session)
        if (conn.responseCode != 401 || conn.getHeaderField(PROOF_HEADER) == null) return conn
        conn.errorStream?.close()
        return request(sessions?.current(bare, drop = session))
    }

    private fun send(method: String, path: String, raw: ByteArray, auth: Boolean, compress: Boolean) = proved(auth) { session ->
        val conn = open(path, auth, session)
        conn.requestMethod = method
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        val bytes = if (compress) {
            conn.setRequestProperty("Content-Encoding", "gzip")
            ByteArrayOutputStream().also { buf -> GZIPOutputStream(buf).use { it.write(raw) } }.toByteArray()
        } else raw
        conn.setFixedLengthStreamingMode(bytes.size)
        conn.outputStream.use { it.write(bytes) }
        conn
    }

    /** GET with a custom read timeout, for the push long-poll. */
    fun get(path: String, readTimeoutMs: Int = 30_000): JSONObject {
        return readJson(proved(true) { session -> open(path, true, session).apply { readTimeout = readTimeoutMs } })
    }

    /**
     * Downloads [path] into [dest], resuming if [dest] already holds part of
     * the file. Large APKs on flaky mobile links benefit from this.
     */
    fun download(path: String, dest: File, expectedSize: Long) {
        val have = if (dest.exists()) dest.length() else 0L
        if (expectedSize > 0 && have == expectedSize) return
        val resumeFrom = if (expectedSize in 1 until have) 0L else have
        val conn = proved(true) { session ->
            open(path, true, session).apply {
                readTimeout = 120_000
                if (resumeFrom > 0) setRequestProperty("Range", "bytes=$resumeFrom-")
            }
        }
        val append = when (conn.responseCode) {
            HttpURLConnection.HTTP_PARTIAL -> true
            HttpURLConnection.HTTP_OK -> false
            else -> throw error(conn)
        }
        if (conn.contentType?.startsWith("text/html") == true) {
            conn.disconnect()
            throw IOException("got a web page instead of the file: a sign-in page or a proxy answered for the server")
        }
        conn.inputStream.use { input ->
            FileOutputStream(dest, append).use { out -> input.copyTo(out, 64 * 1024) }
        }
    }

    private fun open(path: String, auth: Boolean, session: String?): HttpURLConnection {
        val conn = URL(baseUrl + path).openConnection() as HttpURLConnection
        conn.connectTimeout = 20_000
        conn.readTimeout = 30_000
        conn.setRequestProperty("User-Agent", "armada-android-agent/${BuildConfig.VERSION_NAME}")
        if (auth) deviceKey()?.let { conn.setRequestProperty("Authorization", "Bearer $it") }
        if (session != null) conn.setRequestProperty("X-Armada-Session", session)
        return conn
    }

    private fun readJson(conn: HttpURLConnection): JSONObject {
        val code = conn.responseCode
        // The server accepts compressed check-ins (it says so in reply to a
        // plain one); mobile data is metered, and they halve in size.
        if (conn.getHeaderField("X-Armada-Accept-Encoding")?.contains("gzip") == true) gzipAccepted = true
        if (code >= 300) throw error(conn)
        if (code == HttpURLConnection.HTTP_NO_CONTENT) return JSONObject()
        val text = conn.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
        return if (text.isBlank()) JSONObject() else try {
            JSONObject(text)
        } catch (e: JSONException) {
            // A network's sign-in page answers 200 too. Taking that for the
            // server would lose what was sent.
            throw IOException("the answer didn't come from an Armada server: a proxy or a network sign-in page may be in between", e)
        }
    }

    private fun error(conn: HttpURLConnection): ApiException {
        val proof = conn.getHeaderField(PROOF_HEADER) ?: ""
        val text = (conn.errorStream ?: return ApiException(conn.responseCode, "HTTP ${conn.responseCode}", proof))
            .use { it.readBytes().toString(Charsets.UTF_8) }
        val said = runCatching { JSONObject(text).optString("error") }.getOrNull().orEmpty()
        return ApiException(conn.responseCode, said.ifEmpty { text.take(300) }, proof, server = said.isNotEmpty())
    }

    companion object {
        /** Bodies smaller than this aren't worth compressing. */
        const val GZIP_MIN_BODY = 512
        private const val PROOF_HEADER = "X-Armada-Proof"

        /** Learned from the server; shared by every client in the process. */
        @Volatile
        var gzipAccepted = false
    }
}
