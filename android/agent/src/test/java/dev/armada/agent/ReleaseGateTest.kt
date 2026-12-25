package dev.armada.agent

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.time.Instant
import java.util.Base64

class ReleaseGateTest {
    @get:Rule val tmp = TemporaryFolder()

    /** An Ed25519 key from the JDK: signs like armadactl does. */
    private class SignKey {
        private val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        private val raw = pair.public.encoded.takeLast(32).toByteArray()
        val public: String = Base64.getEncoder().encodeToString(raw)
        val id = MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { "%02x".format(it) }.take(32)
        fun sign(m: ByteArray): String =
            Base64.getEncoder().encodeToString(Signature.getInstance("Ed25519").run { initSign(pair.private); update(m); sign() })
        fun json(): JSONObject = JSONObject().put("id", id).put("public", public)
    }

    private fun envelope(doc: JSONObject, vararg keys: SignKey): JSONObject {
        val m = "armada-trust-v1\n${doc.getString("type")}\n".toByteArray() + ReleaseTrust.canonical(doc)
        return JSONObject().put("signed", doc)
            .put("signatures", JSONArray(keys.map { JSONObject().put("keyid", it.id).put("sig", it.sign(m)) }))
    }

    private val rootKey = SignKey()
    private val ci = SignKey()
    private val serverKey = SignKey()
    private val pkg = "com.acme.app"
    private val sha = "ab".repeat(32)
    private var now = Instant.parse("2026-12-22T12:00:00Z")
    private var pin = ""
    private var fetches = 0
    private lateinit var serve: () -> JSONObject?
    private lateinit var dir: File

    private fun root(k: SignKey): JSONObject = envelope(JSONObject().put("type", "root").put("version", 1)
        .put("keys", JSONArray().put(k.json())).put("threshold", 1).put("created", "2026-12-01T00:00:00Z"), k)

    private fun bundle(version: Int = 1, signer: SignKey = rootKey): JSONObject = JSONObject().put("roots", JSONArray().put(root(signer)))
        .put("delegations", envelope(JSONObject().put("type", "delegations").put("version", version).put("expires", "2027-03-01T00:00:00Z")
            .put("keys", JSONArray().put(JSONObject().put("name", "ci").put("key", ci.json()))), signer))

    private fun manifest(edit: JSONObject.() -> Unit = {}): JSONObject = envelope(JSONObject().put("type", "release").put("package", pkg)
        .put("version", "2.1.0").put("sha256", sha).put("size", 1234).put("os", "android").put("security_version", 0)
        .put("version_code", 210).apply(edit), ci)

    /** An offer as the server sends it, parsed from text like the real one. */
    private fun offer(manifest: JSONObject?, edit: JSONObject.() -> Unit = {}): JSONObject {
        val payload = "armada-release-v1\n$pkg\n2.1.0\n$sha\n".toByteArray()
        val u = JSONObject().put("package", pkg).put("version", "2.1.0").put("sha256", sha).put("size", 1234)
            .put("version_code", 210).put("signature", serverKey.sign(payload)).apply(edit)
        if (manifest != null) u.put("manifest", manifest)
        return JSONObject(u.toString())
    }

    private fun gate(store: TrustStore = TrustStore(dir)) =
        ReleaseGate(store, { pin }, { fetches++; serve() }, { serverKey.public }, setOf("arm64", "arm"), { now })

    private fun refused(part: String, u: JSONObject, g: ReleaseGate = gate()) {
        val e = assertThrows(part, TrustException::class.java) { g.check(u) }
        assertTrue("\"${e.message}\" doesn't say \"$part\"", e.message!!.contains(part))
        assertTrue("\"${e.message}\"", e.message!!.contains("refusing to install"))
    }

    @Before
    fun setUp() {
        dir = File(tmp.root, "trust")
        serve = { bundle() }
    }

    @Test
    fun withoutARootTheServersSignatureDecides() {
        serve = { null } // an older server, or one without release trust
        gate().check(offer(null))
        assertEquals("nothing to ask about", 0, fetches)
        refused("signature is invalid", offer(null) { put("sha256", "cd".repeat(32)) })
        refused("signature is invalid", offer(null) { put("signature", "") })
        refused("signature is invalid", offer(null) { remove("signature") })
        gate().refresh()
        assertFalse(TrustStore(dir).get().active)
    }

    @Test
    fun aDeviceWithARootNeedsAManifest() {
        gate().refresh()
        assertTrue(TrustStore(dir).get().active)
        gate().check(offer(manifest()))
        // The server's own signature is good on all of these, and not enough.
        refused("no signed manifest", offer(null))
        refused("no signed manifest", offer(null) { put("manifest", JSONObject.NULL) })
        refused("isn't a document", offer(null) { put("manifest", "x") })
        // Nor is it when the server stops offering a root, or can't be reached.
        serve = { null }
        refused("no signed manifest", offer(null))
        serve = { throw IOException("offline") }
        refused("no signed manifest", offer(null))
        gate().check(offer(manifest()))
    }

    @Test
    fun anOfferWithAManifestTakesTheRootFirst() {
        gate().check(offer(manifest()))
        assertTrue(TrustStore(dir).get().active)
        refused("no signed manifest", offer(null))
    }

    @Test
    fun theManifestMustDescribeThisRelease() {
        gate().refresh()
        for ((part, m) in mapOf(
            "for package" to manifest { put("package", "com.acme.other") },
            "for version" to manifest { put("version", "2.2.0") },
            "digest" to manifest { put("sha256", "cd".repeat(32)) },
            "size" to manifest { put("size", 1235) },
            "versionCode" to manifest { put("version_code", 209) },
            "for linux" to manifest { put("os", "linux") },
            "for amd64" to manifest { put("arch", "amd64") },
        )) refused(part, offer(m))
        gate().check(offer(manifest { put("arch", "arm") }))
        gate().check(offer(manifest { remove("os"); remove("version_code") }))
    }

    @Test
    fun aMismatchDoesntRaiseTheFloor() {
        gate().refresh()
        refused("for version", offer(manifest { put("version", "9").put("security_version", 9) }))
        gate().check(offer(manifest { put("security_version", 2) }))
        refused("a rollback", offer(manifest { put("security_version", 1) }))
    }

    @Test
    fun aPinnedRootIsTheOnlyOneTaken() {
        val other = SignKey()
        pin = ReleaseTrust.hash(root(rootKey))
        serve = { bundle(signer = other) }
        assertThrows(TrustException::class.java) { gate().refresh() }
        refused("is pinned", offer(manifest()))
        serve = { null }
        assertThrows(NoRootException::class.java) { gate().refresh() } // said, not passed over
        refused("is pinned", offer(null)) // not even with the server's signature
        serve = { throw IOException("offline") }
        refused("is pinned", offer(null))
        serve = { bundle() }
        gate().check(offer(manifest()))
        pin = "nonsense"
        dir = File(tmp.root, "another device")
        refused("is pinned", offer(manifest()))
    }

    @Test
    fun anotherRootLaterIsIgnored() {
        gate().refresh()
        val mine = ReleaseTrust.hash(TrustStore(dir).get().root!!)
        serve = { bundle(version = 2, signer = SignKey()) }
        assertThrows(TrustException::class.java) { gate().refresh() }
        assertEquals(mine, ReleaseTrust.hash(TrustStore(dir).get().root!!))
        gate().check(offer(manifest())) // what the device has still decides
    }

    @Test
    fun oneDamagedCopyIsSurvivedTwoStopInstalls() {
        gate().check(offer(manifest { put("security_version", 5) }))
        val files = dir.listFiles()!!.sorted()
        assertEquals(listOf("trust.json", "trust.json.bak"), files.map { it.name })
        for (f in files) {
            val good = f.readText()
            for (bad in listOf("", "{", "[]", """{"root":1}""", good.take(good.length / 2))) {
                f.writeText(bad)
                refused("a rollback", offer(manifest { put("security_version", 4) })) // the floor survived too
                f.writeText(good)
            }
            f.delete()
            refused("a rollback", offer(manifest { put("security_version", 4) }))
            f.writeText(good)
        }
        files.forEach { it.writeText("{") }
        refused("damaged", offer(manifest { put("security_version", 5) }))
        refused("damaged", offer(null))
        assertThrows(TrustException::class.java) { gate().refresh() }
        assertEquals("the damaged files are kept", listOf("{", "{"), files.map { it.readText() })
    }

    @Test
    fun nothingIsInstalledIfTheFloorCantBeSaved() {
        val store = TrustStore(dir)
        gate(store).refresh()
        File(dir, "trust.json.tmp").mkdir() // the next save can't write its file
        val e = assertThrows(TrustException::class.java) { gate(store).check(offer(manifest { put("security_version", 7) })) }
        assertTrue(e.message!!, e.message!!.contains("could not save"))
        assertEquals("unchanged in memory", emptyMap<String, Long>(), store.get().securityVersions.toMap())
    }
}
