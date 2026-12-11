package dev.armada.agent

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ActionJournalTest {
    /** SharedPreferences stand-in; a "restart" is a new journal over the same store. */
    private class MemStore : JournalStore {
        var data = ""
        var failWrites = false
        override fun read() = data
        override fun write(json: String): Boolean {
            if (failWrites) return false
            data = json
            return true
        }
    }

    private var clock = 1_000_000L
    private fun journal(s: MemStore) = ActionJournal(s) { clock }
    private fun action(id: String, type: String) = JSONObject().put("id", id).put("type", type)
    private fun ids(l: List<JSONObject>) = l.map { it.getString("id") }

    @Test
    fun anActionHandedOutTwiceRunsOnce() {
        val s = MemStore()
        val j = journal(s)
        val first = j.receive(listOf(action("a1", "lock")))
        assertEquals(listOf("a1"), first.ack)
        assertEquals(listOf("a1"), ids(first.run))
        // The acknowledgement was lost; the server hands it out again.
        val again = j.receive(listOf(action("a1", "lock"), action("a2", "netcheck")))
        assertEquals(listOf("a1", "a2"), again.ack)
        assertEquals(listOf("a2"), ids(again.run))
        // Also after a restart.
        val after = journal(s).receive(listOf(action("a1", "lock")))
        assertEquals(listOf("a1"), after.ack)
        assertTrue(after.run.isEmpty())
    }

    @Test
    fun anActionThatCantBeRecordedIsNeitherAcknowledgedNorRun() {
        val s = MemStore()
        val j = journal(s)
        s.failWrites = true
        val got = j.receive(listOf(action("a1", "wipe")))
        assertTrue(got.ack.isEmpty())
        assertTrue(got.run.isEmpty())
        // Next time it can be recorded: it runs then.
        s.failWrites = false
        assertEquals(listOf("a1"), ids(j.receive(listOf(action("a1", "wipe"))).run))
        // A start that can't be recorded means don't run.
        s.failWrites = true
        assertFalse(j.start("a1"))
    }

    @Test
    fun resultsSurviveARestartUntilDelivered() {
        val s = MemStore()
        val j = journal(s)
        j.receive(listOf(action("a1", "lock")))
        assertTrue(j.start("a1"))
        j.finish("a1", ActionJournal.Result("succeeded", "screen locked", 0))
        // Not delivered (offline), then the agent restarts.
        val j2 = journal(s)
        assertEquals(listOf("a1" to ActionJournal.Result("succeeded", "screen locked", 0)), j2.unreported())
        assertTrue(j2.interrupted().isEmpty()) // it finished: nothing to settle
        j2.reported("a1")
        assertTrue(j2.unreported().isEmpty())
    }

    @Test
    fun anInterruptedActionIsReportedUnknownUnlessItIsSafeToRepeat() {
        val s = MemStore()
        val j = journal(s)
        j.receive(listOf(action("w", "wipe"), action("n", "netcheck"), action("r", "reboot")))
        j.start("w")
        j.start("n")
        // The process dies here: "r" was recorded and acknowledged but never started.
        val j2 = journal(s)
        val interrupted = j2.interrupted()
        assertEquals(setOf("w" to false, "n" to true), interrupted.map { it.action.getString("id") to it.rerun }.toSet())
        val unknown = j2.unreported()
        assertEquals(listOf("w"), unknown.map { it.first })
        assertEquals("unknown", unknown[0].second.status)
        assertTrue(unknown[0].second.output.contains("wipe"))
        assertEquals(listOf("r"), ids(j2.notStarted()))
        // A repeat of the wipe from the server still doesn't run it.
        assertTrue(j2.receive(listOf(action("w", "wipe"))).run.isEmpty())
        // Settled once: a second look finds nothing new to mark.
        assertEquals(listOf("n"), journal(s).interrupted().map { it.action.getString("id") })
    }

    @Test
    fun deliveredResultsAreForgottenAfterADay() {
        val s = MemStore()
        val j = journal(s)
        j.receive(listOf(action("a1", "lock"), action("a2", "lock")))
        j.start("a1"); j.finish("a1", ActionJournal.Result("succeeded", "", 0)); j.reported("a1")
        j.start("a2"); j.finish("a2", ActionJournal.Result("succeeded", "", 0)) // not delivered
        clock += ActionJournal.KEEP_MS - 1
        j.prune()
        assertEquals(2, j.size())
        assertTrue(j.receive(listOf(action("a1", "lock"))).run.isEmpty()) // still recognised
        clock += 2
        j.prune()
        assertEquals(1, j.size()) // a2 waits for delivery however long it takes
        assertEquals(listOf("a2"), j.unreported().map { it.first })
    }

    @Test
    fun anUnreadableJournalStartsOver() {
        val s = MemStore()
        s.data = "{not json"
        val j = journal(s)
        assertEquals(listOf("a1"), ids(j.receive(listOf(action("a1", "netcheck"))).run))
        assertEquals(1, JSONObject(s.data).length())
    }
}
