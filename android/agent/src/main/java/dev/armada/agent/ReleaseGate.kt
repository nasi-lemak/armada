package dev.armada.agent

import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.time.Instant

/**
 * Keeps the release trust on disk, apart from the agent's other state. Two
 * copies are written, one after the other: nobody can repair a file on a
 * locked-down device by hand, so one damaged copy must not end updates. If
 * neither can be read the agent installs nothing (it fails closed).
 */
class TrustStore(private val dir: File) {
    private val files = listOf(File(dir, "trust.json"), File(dir, "trust.json.bak"))
    private var loaded: ReleaseTrust? = null

    /** The current trust. Change it only through [update]. */
    @Synchronized
    fun get(): ReleaseTrust = loaded ?: load().also { loaded = it }

    /**
     * Changes a copy of the trust with [fn], which returns whether anything
     * changed, and saves it before it counts. If saving fails nothing has
     * changed, and this throws.
     */
    @Synchronized
    fun update(fn: (ReleaseTrust) -> Boolean) {
        val next = ReleaseTrust.fromJson(JSONObject(get().toJson().toString()))
        if (!fn(next)) return
        val text = next.toJson().toString()
        try {
            dir.mkdirs()
            write(files[0], text)
        } catch (e: IOException) {
            throw TrustException("could not save the release trust: ${e.message}")
        }
        loaded = next
        // The first copy counts already; without the second there is only no spare.
        try { write(files[1], text) } catch (_: IOException) { }
    }

    private fun load(): ReleaseTrust {
        val present = files.filter { it.exists() }
        if (present.isEmpty()) return ReleaseTrust()
        for (f in present) {
            try {
                return ReleaseTrust.fromJson(JSONObject(f.readText()))
            } catch (_: IOException) {
            } catch (_: JSONException) {
            } catch (_: TrustException) {
            }
        }
        throw TrustException("the release trust on this device is damaged; refusing to install")
    }

    private fun write(f: File, text: String) {
        val tmp = File(f.path + ".tmp")
        FileOutputStream(tmp).use {
            it.write(text.toByteArray())
            it.fd.sync()
        }
        if (!tmp.renameTo(f)) throw IOException("could not replace ${f.name}")
        // Make the rename itself durable, where the system lets us.
        try { FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) } } catch (_: IOException) { }
    }
}

/**
 * Decides whether a release may be installed, before anything is
 * downloaded: a manifest signed under the device's release root or, on a
 * device without a root, the server key's signature. The Android side of
 * internal/agent/trust.go.
 */
class ReleaseGate(
    private val store: TrustStore,
    /** The root's hash from the setup QR code, "" if it had none. */
    private val pin: () -> String,
    /** Asks the server for its roots and delegations; null if it has none to give. */
    private val fetch: () -> JSONObject?,
    /** The server's own signing key (base64), learned at enrollment. */
    private val serverKey: () -> String?,
    /** The architectures this device runs, as Go names them. */
    private val archs: Set<String>,
    private val now: () -> Instant = Instant::now,
    private val log: (String) -> Unit = {},
) {
    /**
     * Fetches the roots and delegations and moves the trust forward. Takes
     * the server's first root if the device has none. A server without
     * release trust is not an error.
     */
    fun refresh() {
        val bundle = fetch()
        var refused: TrustException? = null
        store.update { t ->
            val had = t.active
            val u = t.update(bundle, pin(), now())
            if (u.error != null && !(u.error is NoRootException && pin().isEmpty())) refused = u.error
            if (!had && t.active) log("release root taken; releases must now be signed by its delegated keys")
            u.changed
        }
        refused?.let { throw it }
    }

    /** Throws unless the offered release [u] may be installed. */
    fun check(u: JSONObject) {
        val offered = !u.isNull("manifest")
        if (store.get().active || pin().isNotEmpty() || offered) {
            // What is on the device still decides if the server can't be
            // asked, or what it sends is refused.
            try { refresh() } catch (e: Exception) { log("release trust not refreshed: ${e.message}") }
        }
        if (!store.get().active) {
            if (pin().isNotEmpty()) throw TrustException("release root ${pin()} is pinned but the server doesn't offer it; refusing to install")
            return checkServerSignature(u)
        }
        if (!offered) throw TrustException("release has no signed manifest and this device requires one; refusing to install")
        val manifest = u.optJSONObject("manifest") ?: throw TrustException("release manifest isn't a document; refusing to install")
        store.update { t ->
            val m = try {
                t.verify(manifest, now())
            } catch (e: TrustException) {
                throw TrustException("release manifest: ${e.message}; refusing to install")
            }
            mismatch(m, u)?.let { throw TrustException("$it; refusing to install") }
            // Raise the floor before installing: if saving it fails nothing
            // is installed, so the floor never lags behind what is.
            t.accept(m)
        }
    }

    private fun mismatch(m: ReleaseTrust.Manifest, u: JSONObject): String? = when {
        m.pkg != u.getString("package") -> "manifest is for package \"${m.pkg}\", not \"${u.getString("package")}\""
        m.version != u.getString("version") -> "manifest is for version \"${m.version}\", not \"${u.getString("version")}\""
        m.sha256 != u.getString("sha256") -> "manifest digest doesn't match the artifact"
        m.size != u.getLong("size") -> "manifest size doesn't match the artifact"
        m.versionCode != 0L && m.versionCode != u.optLong("version_code", 0) ->
            "manifest is for versionCode ${m.versionCode}, not ${u.optLong("version_code", 0)}"
        m.os.isNotEmpty() && m.os != "android" -> "release is for ${m.os}, not Android"
        m.arch.isNotEmpty() && m.arch !in archs -> "release is for ${m.arch}, not this device (${archs.joinToString("/")})"
        else -> null
    }

    private fun checkServerSignature(u: JSONObject) {
        val key = serverKey() ?: throw TrustException("no release signing key; re-enroll the device")
        val payload = "armada-release-v1\n${u.getString("package")}\n${u.getString("version")}\n${u.getString("sha256")}\n"
        val k = ReleaseTrust.base64(key)
        val sig = ReleaseTrust.base64(u.optString("signature"))
        if (k == null || sig == null || !ReleaseTrust.ed25519(k, sig, payload.toByteArray())) {
            throw TrustException("release signature is invalid; refusing to install")
        }
    }
}
