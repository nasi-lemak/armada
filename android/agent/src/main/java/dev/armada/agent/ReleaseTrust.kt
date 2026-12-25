package dev.armada.agent

import com.google.crypto.tink.subtle.Ed25519Verify
import org.json.JSONArray
import org.json.JSONObject
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.time.DateTimeException
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Base64

/** A trust document or a release was refused. */
open class TrustException(message: String) : Exception(message)

/** The server has no release root to start from. */
class NoRootException : TrustException("the server has no release root")

/**
 * Release trust: who may sign releases, and how this device checks that a
 * release was signed by them. This is internal/trust in Kotlin; the rules
 * are explained there. The two must agree: the Go tests write
 * trust_vectors.json, and ReleaseTrustTest runs the same steps here.
 *
 * Signatures are checked over the canonical form of the parsed values, and
 * those same values are used, so nothing depends on how forgiving the JSON
 * parser is. Uses no Android classes, so it runs in plain unit tests.
 */
class ReleaseTrust(
    var root: JSONObject? = null,
    var delegations: JSONObject? = null,
    var delegationsVersion: Long = 0,
    val securityVersions: MutableMap<String, Long> = sortedMapOf(),
) {
    /** Whether the device has a root, and so requires signed manifests. */
    val active: Boolean get() = root != null

    class Update(val changed: Boolean, val error: TrustException?)

    /**
     * Moves the trust forward with a bundle from the server. Without a root
     * it starts from the root whose hash is [pin] or, with no pin, from the
     * bundle's first (trust on first use). Progress made before an error (a
     * newer root) is kept.
     */
    fun update(bundle: JSONObject?, pin: String, now: Instant): Update {
        val roots = bundle?.optJSONArray("roots")
            ?.let { a -> (0 until a.length()).mapNotNull { a.optJSONObject(it) } }.orEmpty()
        if (bundle == null || roots.isEmpty()) return Update(false, if (root == null) NoRootException() else null)
        var changed = false
        try {
            val have = root
            var cur = if (have != null) parseRoot(have) else {
                val start = if (pin.isEmpty()) roots[0] else roots.firstOrNull { hashOrNull(it) == pin }
                    ?: throw TrustException("the server's roots don't include the pinned root $pin")
                parseRoot(start).also { root = start; changed = true }
            }
            // Follow rotations: each root must be signed by the one before.
            while (true) {
                val next = roots.firstOrNull { versionOrNull(it) == cur.version + 1 } ?: break
                cur = nextRoot(cur, next)
                root = next
                changed = true
            }
            if (bundle.isNull("delegations")) return Update(changed, null)
            val offered = bundle.optJSONObject("delegations") ?: throw TrustException("no delegations document")
            val d = parseDelegations(cur, offered, now, delegationsVersion)
            val old = delegations
            if (old == null || hashOrNull(old) != hash(offered) || d.version != delegationsVersion) {
                delegations = offered
                delegationsVersion = d.version
                changed = true
            }
            return Update(changed, null)
        } catch (e: TrustException) {
            return Update(changed, e)
        }
    }

    /**
     * Checks a release manifest: a delegated key signed it, the delegations
     * haven't expired, and its security version isn't below one already
     * accepted for the package.
     */
    fun verify(manifest: JSONObject, now: Instant): Manifest {
        val r = parseRoot(root ?: throw NoRootException())
        val del = delegations ?: throw TrustException("no release keys are delegated yet")
        val d = parseDelegations(r, del, now, delegationsVersion)
        val m = parseManifest(d, manifest)
        val floor = securityVersions[m.pkg] ?: 0
        if (m.securityVersion < floor) {
            throw TrustException("${m.pkg} ${m.version} has security version ${m.securityVersion}, below $floor already accepted (a rollback)")
        }
        return m
    }

    /** Raises the package's security-version floor. Returns whether that changed anything. */
    fun accept(m: Manifest): Boolean {
        if (m.securityVersion <= (securityVersions[m.pkg] ?: 0)) return false
        securityVersions[m.pkg] = m.securityVersion
        return true
    }

    fun toJson(): JSONObject {
        val o = JSONObject()
        root?.let { o.put("root", it) }
        delegations?.let { o.put("delegations", it) }
        o.put("delegations_version", delegationsVersion)
        val floors = JSONObject()
        for ((pkg, v) in securityVersions) floors.put(pkg, v)
        return o.put("security_versions", floors)
    }

    class Manifest(
        val pkg: String, val version: String, val sha256: String, val size: Long,
        val os: String, val arch: String, val securityVersion: Long, val versionCode: Long,
    )

    private class Key(val id: String, val public: ByteArray)
    private class Root(val version: Long, val keys: List<Key>, val threshold: Long)
    private class Delegation(val key: Key, val packages: List<String>) {
        fun covers(pkg: String) = packages.isEmpty() || pkg in packages
    }
    private class Delegations(val version: Long, val keys: List<Delegation>)

    companion object {
        // Limits on what a document may hold: it comes from the server,
        // which the device does not trust.
        private const val MAX_KEYS = 32
        private const val MAX_SIGNATURES = 32
        private const val MAX_PACKAGES = 256
        private const val MAX_DOC_BYTES = 64 * 1024

        /** Reads what [toJson] wrote. Anything unexpected is an error, never an empty trust. */
        fun fromJson(o: JSONObject): ReleaseTrust {
            onlyFields(o, "root", "delegations", "delegations_version", "security_versions")
            val t = ReleaseTrust(objectOrNull(o, "root"), objectOrNull(o, "delegations"), long(o, "delegations_version"))
            objectOrNull(o, "security_versions")?.let { f -> for (pkg in f.keys()) t.securityVersions[pkg] = long(f, pkg) }
            return t
        }

        /** Identifies a document ("sha256:<hex>" of its canonical form), whoever signed it. */
        fun hash(envelope: JSONObject): String = "sha256:" + sha256Hex(canonical(signed(envelope)))

        private fun hashOrNull(e: JSONObject): String? = try { hash(e) } catch (_: TrustException) { null }

        // ---- documents ----

        private fun signed(e: JSONObject): JSONObject = e.optJSONObject("signed") ?: throw TrustException("no signed document")

        /** The signed document, if it has the right type and only [fields]: one a device doesn't fully understand isn't trusted. */
        private fun document(e: JSONObject, type: String, vararg fields: String): JSONObject {
            val doc = signed(e)
            onlyFields(doc, "type", *fields)
            val got = string(doc, "type")
            if (got != type) throw TrustException("expected a $type document, got \"$got\"")
            return doc
        }

        private fun rootDocument(e: JSONObject) = document(e, "root", "version", "keys", "threshold", "created")

        private fun versionOrNull(e: JSONObject): Long? =
            try { long(rootDocument(e), "version") } catch (_: TrustException) { null }

        private fun parseRoot(e: JSONObject): Root {
            val doc = rootDocument(e)
            val version = long(doc, "version")
            if (version < 1) throw TrustException("root version must be 1 or more")
            val keys = objects(doc, "keys").map { key(it) }
            checkKeys(keys)
            val threshold = long(doc, "threshold")
            if (threshold < 1 || threshold > keys.size) throw TrustException("root threshold must be between 1 and ${keys.size}")
            checkSigned(e, "root", keys, threshold)
            return Root(version, keys, threshold)
        }

        /** The root that follows [cur]: signed by cur's keys and by its own. */
        private fun nextRoot(cur: Root, e: JSONObject): Root {
            val r = parseRoot(e)
            if (r.version != cur.version + 1) throw TrustException("root version ${r.version} doesn't follow ${cur.version}")
            try {
                checkSigned(e, "root", cur.keys, cur.threshold)
            } catch (x: TrustException) {
                throw TrustException("root ${r.version} isn't signed by root ${cur.version}: ${x.message}")
            }
            return r
        }

        private fun parseDelegations(root: Root, e: JSONObject, now: Instant, minVersion: Long): Delegations {
            val doc = document(e, "delegations", "version", "expires", "keys")
            val expires = try {
                OffsetDateTime.parse(string(doc, "expires")).toInstant()
            } catch (x: DateTimeException) {
                throw TrustException("delegations: expires isn't a time")
            }
            checkSigned(e, "delegations", root.keys, root.threshold)
            val version = long(doc, "version")
            if (version < 1 || version < minVersion) throw TrustException("delegations version $version is older than $minVersion (a replayed list)")
            if (!now.isBefore(expires)) throw TrustException("delegations expired at $expires")
            val list = objects(doc, "keys")
            if (list.size > MAX_KEYS) throw TrustException("too many delegated keys")
            val keys = list.map { d ->
                onlyFields(d, "name", "key", "packages")
                val packages = strings(d, "packages")
                if (packages.size > MAX_PACKAGES) throw TrustException("too many packages in a delegation")
                Delegation(key(d.optJSONObject("key") ?: throw TrustException("a delegation without a key")), packages)
            }
            if (keys.isNotEmpty()) checkKeys(keys.map { it.key })
            return Delegations(version, keys)
        }

        private fun parseManifest(d: Delegations, e: JSONObject): Manifest {
            val doc = document(e, "release", "package", "version", "sha256", "size", "os", "arch", "security_version", "version_code")
            val m = Manifest(
                string(doc, "package"), string(doc, "version"), string(doc, "sha256"), long(doc, "size"),
                string(doc, "os"), string(doc, "arch"), long(doc, "security_version"), long(doc, "version_code"),
            )
            val keys = d.keys.filter { it.covers(m.pkg) }.map { it.key }
            if (keys.isEmpty()) throw TrustException("no key is allowed to sign ${m.pkg}")
            checkSigned(e, "release", keys, 1)
            if (m.securityVersion < 0) throw TrustException("security version can't be negative")
            return m
        }

        // ---- keys and signatures ----

        private fun key(o: JSONObject): Key {
            onlyFields(o, "id", "public")
            val id = string(o, "id")
            val b = base64(string(o, "public"))
            if (b == null || b.size != 32) throw TrustException("key $id: not an ed25519 public key")
            if (sha256Hex(b).take(32) != id) throw TrustException("key $id: ID doesn't match the key")
            return Key(id, b)
        }

        private fun checkKeys(keys: List<Key>) {
            if (keys.isEmpty() || keys.size > MAX_KEYS) throw TrustException("1 to $MAX_KEYS keys required")
            if (keys.distinctBy { it.id }.size != keys.size) throw TrustException("a key is listed twice")
        }

        /** Checks that [threshold] different keys among [keys] signed the document. */
        private fun checkSigned(e: JSONObject, type: String, keys: List<Key>, threshold: Long) {
            val doc = canonical(signed(e))
            val signatures = objects(e, "signatures")
            if (doc.size > MAX_DOC_BYTES || signatures.size > MAX_SIGNATURES) throw TrustException("document too large")
            // The type in the message keeps a signature on one kind of
            // document from passing for another.
            val message = "armada-trust-v1\n$type\n".toByteArray() + doc
            val good = mutableSetOf<String>()
            for (s in signatures) {
                val k = keys.firstOrNull { it.id == string(s, "keyid") } ?: continue
                val sig = base64(string(s, "sig")) ?: continue
                if (k.id !in good && ed25519(k.public, sig, message)) good += k.id
            }
            if (good.size < threshold) throw TrustException("$type needs $threshold valid signature(s) from its keys, has ${good.size}")
        }

        fun ed25519(public: ByteArray, sig: ByteArray, message: ByteArray): Boolean = try {
            Ed25519Verify(public).verify(sig, message)
            true
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: IllegalArgumentException) {
            false // a key of the wrong length
        }

        fun base64(s: String): ByteArray? = try { Base64.getDecoder().decode(s) } catch (_: IllegalArgumentException) { null }

        private fun sha256Hex(b: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

        // ---- reading values: the exact type or an error, absent is the zero value (as in Go) ----

        private fun onlyFields(o: JSONObject, vararg fields: String) {
            for (k in o.keys()) if (k !in fields) throw TrustException("unknown field \"$k\"")
        }

        private fun string(o: JSONObject, k: String): String = when (val v = value(o, k)) {
            null -> ""
            is String -> v
            else -> throw TrustException("$k isn't text")
        }

        private fun long(o: JSONObject, k: String): Long = when (val v = value(o, k)) {
            null -> 0
            is Int -> v.toLong()
            is Long -> v
            else -> throw TrustException("$k isn't a whole number")
        }

        private fun objectOrNull(o: JSONObject, k: String): JSONObject? = when (val v = value(o, k)) {
            null -> null
            is JSONObject -> v
            else -> throw TrustException("$k isn't an object")
        }

        private fun array(o: JSONObject, k: String): List<Any?> = when (val v = value(o, k)) {
            null -> emptyList()
            is JSONArray -> List(v.length()) { v.opt(it) }
            else -> throw TrustException("$k isn't a list")
        }

        private fun objects(o: JSONObject, k: String) = array(o, k).map { it as? JSONObject ?: throw TrustException("$k holds something else than objects") }
        private fun strings(o: JSONObject, k: String) = array(o, k).map { it as? String ?: throw TrustException("$k holds something else than text") }
        private fun value(o: JSONObject, k: String): Any? = o.opt(k).takeUnless { it == JSONObject.NULL }

        // ---- canonical form ----

        /**
         * The document as Go's encoding/json writes it: keys sorted by
         * their UTF-8 bytes, no spaces, and Go's string escapes. Trust
         * documents hold only whole numbers; others are refused, because
         * their original spelling is lost in parsing.
         */
        fun canonical(v: Any?): ByteArray = StringBuilder().also { write(it, v) }.toString().toByteArray()

        private fun write(out: StringBuilder, v: Any?) {
            when (v) {
                null, JSONObject.NULL -> out.append("null")
                is Boolean, is Int, is Long -> out.append(v.toString())
                is String -> quote(out, v)
                is JSONArray -> {
                    out.append('[')
                    for (i in 0 until v.length()) {
                        if (i > 0) out.append(',')
                        write(out, v.opt(i))
                    }
                    out.append(']')
                }
                is JSONObject -> {
                    out.append('{')
                    v.keys().asSequence().sortedWith(byUtf8).forEachIndexed { i, k ->
                        if (i > 0) out.append(',')
                        quote(out, k)
                        out.append(':')
                        write(out, v.opt(k))
                    }
                    out.append('}')
                }
                else -> throw TrustException("a number in the document isn't a whole number")
            }
        }

        private val byUtf8 = Comparator<String> { a, b ->
            val x = a.toByteArray()
            val y = b.toByteArray()
            for (i in 0 until minOf(x.size, y.size)) {
                val c = (x[i].toInt() and 0xff) - (y[i].toInt() and 0xff)
                if (c != 0) return@Comparator c
            }
            x.size - y.size
        }

        private fun quote(out: StringBuilder, s: String) {
            out.append('"')
            for ((i, c) in s.withIndex()) {
                when {
                    c == '"' || c == '\\' -> out.append('\\').append(c)
                    c == '\b' -> out.append("\\b")
                    c == '\u000c' -> out.append("\\f")
                    c == '\n' -> out.append("\\n")
                    c == '\r' -> out.append("\\r")
                    c == '\t' -> out.append("\\t")
                    c < ' ' || c == '<' || c == '>' || c == '&' || c == '\u2028' || c == '\u2029' ->
                        out.append("\\u").append("%04x".format(c.code))
                    // Half of a surrogate pair on its own isn't a character: Go reads it as U+FFFD.
                    c.isHighSurrogate() && !(i + 1 < s.length && s[i + 1].isLowSurrogate()) -> out.append('\ufffd')
                    c.isLowSurrogate() && !(i > 0 && s[i - 1].isHighSurrogate()) -> out.append('\ufffd')
                    else -> out.append(c)
                }
            }
            out.append('"')
        }
    }
}
