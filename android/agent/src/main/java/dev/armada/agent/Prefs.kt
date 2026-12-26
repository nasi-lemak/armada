package dev.armada.agent

import android.annotation.SuppressLint
import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Agent state. Stored in device-protected storage so the agent can check in
 * after a reboot before the user unlocks the device. Backups are disabled in
 * the manifest, so this never leaves the device.
 */
class Prefs(context: Context) {
    private val storage = context.createDeviceProtectedStorageContext()
    private val sp: SharedPreferences = storage.getSharedPreferences("armada", Context.MODE_PRIVATE)

    var serverUrl: String?
        get() = sp.getString("server_url", null)
        set(v) = sp.edit().putString("server_url", v?.trimEnd('/')).apply()

    var enrollmentToken: String?
        get() = sp.getString("enrollment_token", null)
        set(v) = sp.edit().putString("enrollment_token", v).apply()

    /** A secret naming the enrollment under way, saved before its first request. */
    var enrollAttempt: String?
        get() = sp.getString("enroll_attempt", null)
        @SuppressLint("ApplySharedPref")
        set(v) {
            check(sp.edit().putString("enroll_attempt", v).commit()) { "could not save the enrollment attempt" }
        }

    /** Saves the new identity in one write; the token has done its job. */
    @SuppressLint("ApplySharedPref")
    fun saveEnrollment(id: String, key: String, releaseSigningKey: String) {
        val ok = sp.edit().putString("device_id", id).putString("device_key", key)
            .putString("release_signing_key", releaseSigningKey)
            .remove("enrollment_token").remove("enroll_attempt").commit()
        check(ok) { "could not save this device's identity" }
    }

    var deviceId: String?
        get() = sp.getString("device_id", null)
        set(v) = sp.edit().putString("device_id", v).apply()

    var deviceKey: String?
        get() = sp.getString("device_key", null)
        // commit(), not apply(): a rotated key must be on disk before it is
        // used, or a crash could leave the device with a key that no longer works.
        @SuppressLint("ApplySharedPref")
        set(v) {
            sp.edit().putString("device_key", v).commit()
        }

    /** The release root's hash from the setup QR code ("" if it had none): the only root to start from. */
    var releaseRoot: String
        get() = sp.getString("release_root", "") ?: ""
        set(v) = sp.edit().putString("release_root", v).apply()

    /** The server's own release key (base64 Ed25519), learned at enrollment. Used only while the device has no release root. */
    var releaseSigningKey: String?
        get() = sp.getString("release_signing_key", null)
        set(v) = sp.edit().putString("release_signing_key", v).apply()

    var heartbeatSeconds: Int
        get() = sp.getInt("heartbeat_seconds", 30)
        set(v) = sp.edit().putInt("heartbeat_seconds", v).apply()

    /** Failed attempts to reach the server since the last successful check-in. */
    var connFailedSince: Long
        get() = sp.getLong("conn_failed_since", 0L)
        set(v) = sp.edit().putLong("conn_failed_since", v).apply()

    var connFailedAttempts: Int
        get() = sp.getInt("conn_failed_attempts", 0)
        set(v) = sp.edit().putInt("conn_failed_attempts", v).apply()

    /** Readings taken while the server couldn't be reached (a JSON array), oldest first. */
    var backlog: String
        get() = sp.getString("backlog", "[]") ?: "[]"
        set(v) = sp.edit().putString("backlog", v).apply()

    var connLastError: String
        get() = sp.getString("conn_last_error", "") ?: ""
        set(v) = sp.edit().putString("conn_last_error", v).apply()

    var managedPackages: List<String>
        get() = sp.getString("managed_packages", null)?.let { s ->
            val a = JSONArray(s)
            List(a.length()) { a.getString(it) }
        } ?: emptyList()
        set(v) = sp.edit().putString("managed_packages", JSONArray(v).toString()).apply()

    var disableDebugging: Boolean
        get() = sp.getBoolean("disable_debugging", true)
        set(v) = sp.edit().putBoolean("disable_debugging", v).apply()

    var blockUninstall: Boolean
        get() = sp.getBoolean("block_uninstall", true)
        set(v) = sp.edit().putBoolean("block_uninstall", v).apply()

    /** Applied configuration profiles: {key: {hash, status, message, profile_id, updated_at}}. */
    @get:Synchronized @set:Synchronized
    var configState: JSONObject
        get() = JSONObject(sp.getString("config_state", "{}") ?: "{}")
        set(v) = sp.edit().putString("config_state", v.toString()).apply()

    /** A self-update in flight: {deployment_id, release_id, version}. Written
     *  synchronously: the install kills this process moments later. */
    @get:Synchronized @set:Synchronized
    var pendingSelfUpdate: JSONObject?
        get() = sp.getString("pending_self_update", null)?.let { JSONObject(it) }
        @SuppressLint("ApplySharedPref")
        set(v) {
            sp.edit().putString("pending_self_update", v?.toString()).commit()
        }

    /** Update reports that could not be delivered yet. Written with commit() so
     *  they survive the process being killed by a self-update right after. */
    @SuppressLint("ApplySharedPref")
    @Synchronized
    fun addToOutbox(report: JSONObject) {
        val a = JSONArray(sp.getString("outbox", "[]"))
        a.put(report)
        sp.edit().putString("outbox", a.toString()).commit()
    }

    @Synchronized
    fun outbox(): List<JSONObject> {
        val a = JSONArray(sp.getString("outbox", "[]"))
        return List(a.length()) { a.getJSONObject(it) }
    }

    /** Removes one queued report (reports queued meanwhile stay). */
    @SuppressLint("ApplySharedPref")
    @Synchronized
    fun removeFromOutbox(report: JSONObject) {
        val text = report.toString()
        var removed = false
        val left = JSONArray()
        for (r in outbox()) if (!removed && r.toString() == text) removed = true else left.put(r)
        sp.edit().putString("outbox", left.toString()).commit()
    }

    /** Where the release trust is kept: with this state, but in files of its own. */
    val trustDir = File(storage.noBackupFilesDir, "trust")

    /** Where APKs are downloaded: updates install before the first unlock too. */
    val downloadDir = File(storage.noBackupFilesDir, "downloads")

    val isEnrolled: Boolean get() = !deviceKey.isNullOrEmpty() && !deviceId.isNullOrEmpty()

    /** The remote action journal, written with commit(): an action is on disk before it is acknowledged or run. */
    val actionJournalStore = object : JournalStore {
        override fun read(): String = sp.getString("action_journal", "") ?: ""
        @SuppressLint("ApplySharedPref")
        override fun write(json: String): Boolean = sp.edit().putString("action_journal", json).commit()
    }
}
