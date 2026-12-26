package dev.armada.agent

import java.io.IOException

/** A complete file that isn't the release. */
class WrongFileException(message: String) : Exception(message)

/**
 * Decides what a failed download means. A bad connection is no verdict on
 * the release: the update stays under way, the server offers it again at a
 * later check-in, and the download goes on from where it stopped. It fails
 * when the server or the release itself is the reason, when the complete
 * file was wrong twice, or after [MAX] tries in a row that got no further.
 *
 * Counts are kept in memory: a restarted agent starts counting again.
 */
class DownloadTries {
    private class Try(var have: Long = 0, var n: Int = 0, var bad: Int = 0)

    private val tries = HashMap<String, Try>()

    /** The status and message to report. [have] is how much of [size] is there. */
    @Synchronized
    fun failed(key: String, e: Exception, have: Long, size: Long): Pair<String, String> {
        val msg = e.message ?: e.toString()
        val wrong = e is WrongFileException
        if (!wrong && !interrupted(e)) {
            tries.remove(key)
            return "failed" to msg
        }
        val t = tries.getOrPut(key) { Try() }
        if (have > t.have) t.n = 0
        t.have = have
        t.n++
        if (wrong) t.bad++
        if (t.bad >= 2) {
            tries.remove(key)
            return "failed" to "$msg, twice"
        }
        if (t.n >= MAX) {
            tries.remove(key)
            return "failed" to "$msg (${t.n} tries in a row got no further)"
        }
        val at = if (size > 0 && have > 0) " at ${have * 100 / size}%" else ""
        return "downloading" to "interrupted$at; going on at a later check-in: $msg"
    }

    @Synchronized
    fun done(key: String) {
        tries.remove(key)
    }

    companion object {
        const val MAX = 10

        fun interrupted(e: Exception): Boolean = e is IOException || (e is ApiException && !e.refused)
    }
}
