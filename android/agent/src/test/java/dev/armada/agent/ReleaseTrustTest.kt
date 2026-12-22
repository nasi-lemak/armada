package dev.armada.agent

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

/** Replays what internal/trust (Go) did, step by step: the two must agree. */
class ReleaseTrustTest {
    private val vectors = JSONObject(javaClass.getResourceAsStream("/trust_vectors.json")!!.use { it.readBytes().toString(Charsets.UTF_8) })

    @Test
    fun hashesDocumentsLikeGo() {
        val cases = vectors.getJSONArray("canonical")
        assertTrue(cases.length() >= 8)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val doc = c.getString("doc")
            assertEquals(doc, c.getString("hash"), ReleaseTrust.hash(JSONObject().put("signed", JSONObject(doc))))
        }
    }

    @Test
    fun decidesLikeGo() {
        var steps = 0
        val scenarios = vectors.getJSONArray("scenarios")
        for (i in 0 until scenarios.length()) {
            val scenario = scenarios.getJSONObject(i)
            var trust = ReleaseTrust()
            val list = scenario.getJSONArray("steps")
            for (j in 0 until list.length()) {
                val step = list.getJSONObject(j)
                val what = "${scenario.getString("name")}: ${step.getString("note")}"
                val now = Instant.parse(step.getString("now"))
                var error: TrustException? = null
                var changed = false
                if (step.has("bundle")) {
                    val u = trust.update(step.getJSONObject("bundle"), step.optString("pin"), now)
                    changed = u.changed
                    error = u.error
                } else {
                    try {
                        changed = trust.accept(trust.verify(step.getJSONObject("manifest"), now))
                    } catch (e: TrustException) {
                        error = e
                    }
                }
                assertEquals("$what: accepted ($error)", step.getBoolean("ok"), error == null)
                assertEquals("$what: changed", step.getBoolean("changed"), changed)
                assertEquals("$what: root", step.getString("root_hash"), trust.root?.let { ReleaseTrust.hash(it) }.orEmpty())
                assertEquals("$what: delegations version", step.getLong("delegations_version"), trust.delegationsVersion)
                val floors = step.getJSONObject("security_versions")
                assertEquals("$what: floors", floors.keys().asSequence().associateWith { floors.getLong(it) }, trust.securityVersions.toMap())
                // What is saved between steps on a device carries over.
                trust = ReleaseTrust.fromJson(JSONObject(trust.toJson().toString()))
                steps++
            }
        }
        assertTrue("only $steps steps", steps >= 50)
    }

    @Test
    fun aSavedTrustThatIsntOneIsAnError() {
        for (bad in listOf(
            """{"root":"x"}""", """{"root":[]}""", """{"delegations":1}""", """{"delegations_version":"1"}""",
            """{"security_versions":{"a":"3"}}""", """{"security_versions":[]}""", """{"rooot":{}}""",
        )) assertThrows(bad, TrustException::class.java) { ReleaseTrust.fromJson(JSONObject(bad)) }
    }
}
