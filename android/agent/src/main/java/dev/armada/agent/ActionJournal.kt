package dev.armada.agent

import org.json.JSONArray
import org.json.JSONObject

/**
 * The action journal makes remote actions run at most once and their results
 * survive restarts, as in the Go agent. Each action the server hands out is
 * recorded before the agent acknowledges it, its start before it runs, and its
 * result before the result is sent. So:
 *
 *  - a check-in response that is lost isn't acknowledged, and the server hands
 *    the action out again;
 *  - an action handed out twice runs once;
 *  - a result that can't be delivered is sent again at later check-ins;
 *  - an action interrupted by a restart, crash or power loss is run again only
 *    if that is harmless (the network check); others are reported "unknown"
 *    rather than risk running twice (a wipe, a reboot).
 *
 * Plain Kotlin (no Android types) so it is tested on the JVM; [JournalStore]
 * is SharedPreferences written with commit() on a device.
 */
class ActionJournal(private val store: JournalStore, private val now: () -> Long = System::currentTimeMillis) {

    data class Result(val status: String, val output: String, val exitCode: Int)

    /** What [receive] decided: the IDs to acknowledge and the actions to run now. */
    data class Received(val ack: List<String>, val run: List<JSONObject>)

    /** An action an earlier run of the agent started and never finished. */
    data class Interrupted(val action: JSONObject, val rerun: Boolean)

    private var entries: JSONObject = load()

    private fun load(): JSONObject {
        val raw = store.read()
        if (raw.isBlank()) return JSONObject()
        // SharedPreferences.commit() replaces its file atomically, so a torn
        // write isn't expected; if the journal is unreadable anyway, start
        // over rather than stop running actions.
        return runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
    }

    private fun save(): Boolean = store.write(entries.toString())

    /**
     * Journals the actions of a check-in response. New ones are recorded (and
     * then acknowledged and run); repeats are acknowledged again but not run.
     * One that can't be recorded is neither: the server hands it out again.
     */
    @Synchronized
    fun receive(actions: List<JSONObject>): Received {
        val ack = mutableListOf<String>()
        val run = mutableListOf<JSONObject>()
        for (a in actions) {
            val id = a.optString("id")
            if (id.isEmpty()) continue
            if (entries.has(id)) {
                ack += id // seen before: started, finished or about to run
                continue
            }
            entries.put(id, JSONObject().put("action", a).put("received_ms", now()))
            if (!save()) {
                entries.remove(id)
                continue
            }
            ack += id
            run += a
        }
        return Received(ack, run)
    }

    /** Records that the action is starting; false if that can't be recorded (then don't run it). */
    @Synchronized
    fun start(id: String): Boolean {
        val e = entries.optJSONObject(id) ?: return false
        e.put("started_ms", now())
        if (save()) return true
        e.remove("started_ms")
        return false
    }

    /** Records the action's result, before it is sent. */
    @Synchronized
    fun finish(id: String, r: Result) {
        val e = entries.optJSONObject(id) ?: JSONObject().put("action", JSONObject().put("id", id)).also { entries.put(id, it) }
        e.put("result", JSONObject().put("status", r.status).put("output", r.output).put("exit_code", r.exitCode))
        save()
    }

    /** Records that the server has the result. */
    @Synchronized
    fun reported(id: String) {
        entries.optJSONObject(id)?.put("reported_ms", now())
        save()
    }

    /** Results recorded but not yet delivered, oldest first. */
    @Synchronized
    fun unreported(): List<Pair<String, Result>> = ids().mapNotNull { id ->
        val e = entries.getJSONObject(id)
        val r = e.optJSONObject("result")
        if (r == null || e.has("reported_ms")) null
        else id to Result(r.getString("status"), r.optString("output"), r.optInt("exit_code"))
    }

    /**
     * Actions started by an earlier run of the agent that have no result. Those
     * safe to repeat are to run again; the others get an "unknown" result here.
     * Call once, when the agent starts.
     */
    @Synchronized
    fun interrupted(): List<Interrupted> {
        val out = mutableListOf<Interrupted>()
        for (id in ids()) {
            val e = entries.getJSONObject(id)
            if (!e.has("started_ms") || e.has("result")) continue
            val a = e.getJSONObject("action")
            val type = a.optString("type")
            if (type in IDEMPOTENT) {
                out += Interrupted(a, rerun = true)
            } else {
                e.put("result", JSONObject().put("status", "unknown").put("exit_code", -1).put("output",
                    "the agent stopped (restart, crash or power loss) while running this $type action; " +
                        "it may or may not have completed, and was not run again"))
                out += Interrupted(a, rerun = false)
            }
        }
        save()
        return out
    }

    /** Actions recorded but never started (the agent stopped in between): run them now. */
    @Synchronized
    fun notStarted(): List<JSONObject> = ids().mapNotNull { id ->
        val e = entries.getJSONObject(id)
        if (e.has("started_ms") || e.has("result")) null else e.getJSONObject("action")
    }

    /** Forgets delivered results after [KEEP_MS] (kept that long to recognise a late repeat). */
    @Synchronized
    fun prune() {
        val cutoff = now() - KEEP_MS
        var changed = false
        for (id in ids()) {
            val reported = entries.getJSONObject(id).optLong("reported_ms", 0L)
            if (reported in 1 until cutoff) {
                entries.remove(id)
                changed = true
            }
        }
        if (changed) save()
    }

    @Synchronized
    fun size(): Int = entries.length()

    private fun ids(): List<String> =
        entries.keys().asSequence().toList().sortedBy { entries.getJSONObject(it).optLong("received_ms") }

    companion object {
        /** Actions that may run again after an interruption. */
        val IDEMPOTENT = setOf("netcheck")
        const val KEEP_MS = 24 * 60 * 60 * 1000L
    }
}

/** Where the journal is kept. [write] returns once the data is durable, false if it couldn't be. */
interface JournalStore {
    fun read(): String
    fun write(json: String): Boolean
}

/** Builds the acknowledgement body. */
fun ackBody(ids: List<String>): JSONObject = JSONObject().put("ids", JSONArray(ids))
