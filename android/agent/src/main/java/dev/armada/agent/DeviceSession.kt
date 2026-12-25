package dev.armada.agent

import org.json.JSONObject
import java.util.Base64

/** The server has bound this device to its hardware key, and that key can't be used here. */
class HardwareKeyException(message: String, cause: Throwable? = null) : Exception("hardware key: $message", cause)

/** The device's hardware key, as far as [DeviceSession] needs it. */
interface DeviceSigner {
    /** What holds the key (its security level). */
    val holder: String

    /** The public key (base64 PKIX DER), or null if there is none. */
    val publicKey: String?

    /** SHA256withECDSA, DER. */
    fun sign(data: ByteArray): ByteArray
}

/**
 * Proves to the server that this device holds its hardware key.
 *
 * The first time, the server binds the device to the key. From then on it
 * takes the device key only together with a session, given for a signature by
 * the hardware key and kept in memory only: a copy of the agent's data is
 * worth nothing on another phone. There is one of these per process, since
 * every [ApiClient] needs the current session.
 */
class DeviceSession(
    private val deviceId: () -> String?,
    private val signer: DeviceSigner,
    private val log: (String) -> Unit,
    /** A clock in ms that doesn't stop while the device sleeps. */
    private val now: () -> Long,
) {
    private var session: String? = null
    private var renewAt = 0L
    /** Until then, don't ask the server (it is too old) or the key (it can't be used). */
    private var idleUntil = 0L
    private var failure: HardwareKeyException? = null

    /**
     * The session for the next request, or null if this device isn't bound.
     * [client] must send the device key alone. [drop] is a session the
     * server didn't take.
     */
    @Synchronized
    fun current(client: ApiClient, drop: String? = null): String? {
        val id = deviceId() ?: return null
        if (drop != null && session == drop) session = null
        val t = now()
        session?.let { if (t < renewAt) return it }
        if (t < idleUntil) return failure?.let { throw it }
        session = null
        failure = null
        idleUntil = 0

        val asked = try {
            client.get(PATH)
        } catch (e: ApiException) {
            if (e.status != 404) throw e
            idleUntil = t + OLD_SERVER_MS // a server from before hardware keys
            return null
        }
        val challenge = asked.getString("challenge")
        val bound = asked.optString("public_key")
        val r = if (bound.isEmpty()) {
            bind(client, id, challenge) ?: return null.also { idleUntil = t + UNBOUND_MS }
        } else {
            val sig = try {
                if (signer.publicKey != bound) throw HardwareKeyException("the server has bound this device to another one")
                signer.sign("armada-device-session-v1\n$id\n$challenge\n".toByteArray())
            } catch (e: Exception) {
                val f = e as? HardwareKeyException ?: HardwareKeyException(e.message ?: e.javaClass.simpleName, e)
                // Tell the server, so that people see why the device went quiet.
                runCatching { client.post(PATH, JSONObject().put("challenge", challenge).put("failure", f.message)) }
                failure = f
                idleUntil = t + FAILED_MS
                throw f
            }
            client.post(PATH, JSONObject().put("challenge", challenge).put("signature", b64(sig)))
        }
        renewAt = t + r.getLong("expires_in") * 1000 * 4 / 5
        return r.getString("session").also { session = it }
    }

    /** Binds the device to its key; null if that isn't possible (it goes on as before). */
    private fun bind(client: ApiClient, id: String, challenge: String): JSONObject? {
        val r = try {
            val key = signer.publicKey ?: throw HardwareKeyException("there is none")
            val sig = signer.sign("armada-device-bind-v1\n$id\n$challenge\n$key\n".toByteArray())
            client.put("/api/v1/agent/hardware-key", JSONObject().put("kind", "android-keystore").put("detail", signer.holder)
                .put("public_key", key).put("challenge", challenge).put("signature", b64(sig)))
        } catch (e: java.io.IOException) {
            throw e // no network; the request itself would fail too
        } catch (e: Exception) {
            log("not bound to the hardware key; the device key alone still identifies this device: ${e.message}")
            return null
        }
        log("this device's key now only works together with its hardware key (${signer.holder})")
        return r
    }

    private fun b64(b: ByteArray) = Base64.getEncoder().encodeToString(b)

    private companion object {
        const val PATH = "/api/v1/agent/session"
        const val FAILED_MS = 30_000L
        const val UNBOUND_MS = 600_000L
        const val OLD_SERVER_MS = 3_600_000L
    }
}
