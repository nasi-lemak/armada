package dev.armada.agent

import android.annotation.SuppressLint
import android.app.ActivityManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.SystemClock
import android.os.UserManager
import android.util.Base64
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The agent's logic, shared by the background service and the license
 * provider. All methods block; call them off the main thread.
 */
class Agent private constructor(private val context: Context) {
    val prefs = Prefs(context)
    private val journal = ActionJournal(prefs.actionJournalStore)
    /** Set once this process has settled the actions an earlier one left unfinished. */
    @Volatile private var recovered = false
    private val config = ConfigSync(context, prefs)
    private val dpm = context.getSystemService(DevicePolicyManager::class.java)
    private val admin = ComponentName(context, AdminReceiver::class.java)

    private val sessions = DeviceSession({ prefs.deviceId }, HardwareKey, { Log.i(TAG, it) }, SystemClock::elapsedRealtime)

    fun api(): ApiClient {
        val url = prefs.serverUrl ?: throw IllegalStateException("server URL not configured; provision the device with the Armada QR code")
        return ApiClient(url, sessions) { prefs.deviceKey }
    }

    /**
     * Holds the push long-poll open for up to [holdSec] seconds. Returns true
     * when the server wants a check-in now (an action is waiting).
     */
    fun waitForWake(holdSec: Int): Boolean =
        api().get("/api/v1/agent/wait?hold=$holdSec", readTimeoutMs = (holdSec + 25) * 1000).optBoolean("wake")

    /** Decides whether an offered release may be installed. */
    val releaseGate = ReleaseGate(
        store = TrustStore(prefs.trustDir),
        pin = { prefs.releaseRoot },
        fetch = {
            try {
                api().get("/api/v1/agent/trust")
            } catch (e: ApiException) {
                if (e.status != 404) throw e
                null // a server from before release trust
            }
        },
        serverKey = { prefs.releaseSigningKey },
        archs = Build.SUPPORTED_ABIS.map { goArch(it) }.toSet(),
        log = { Log.i(TAG, it) },
    )
    /** Set once this process has asked the server for its release root and keys. */
    @Volatile private var trustRefreshed = false

    val isDeviceOwner: Boolean get() = dpm.isDeviceOwnerApp(context.packageName)

    // ---- enrollment ----

    @Synchronized
    fun ensureEnrolled() {
        if (prefs.isEnrolled) return
        val token = prefs.enrollmentToken ?: throw IllegalStateException("not enrolled and no enrollment token")
        val api = api()
        // Saved before the server hears of it: if the reply is lost, the same
        // attempt gets the same identity again, rather than spending the token
        // on a device nobody has the key of.
        val attempt = prefs.enrollAttempt ?: newAttempt().also { prefs.enrollAttempt = it }
        val challenge = api.post("/api/v1/agent/challenge", null, auth = false).getString("challenge")
        val chain = HardwareKey.generate(context, Base64.decode(challenge, Base64.DEFAULT))
        val body = JSONObject()
            .put("token", token)
            .put("name", deviceName())
            .put("info", info())
            .put("attempt", attempt)
            .put("attestation", JSONObject().put("challenge", challenge).put("chain", JSONArray(chain)))
        val r = api.post("/api/v1/agent/enroll", body, auth = false)
        prefs.saveEnrollment(r.getString("device_id"), r.getString("device_key"), r.getString("signing_public_key"))
        prefs.heartbeatSeconds = r.optInt("heartbeat_interval_seconds", 30)
        Log.i(TAG, "enrolled as ${prefs.deviceId}")
    }

    private fun newAttempt(): String {
        val b = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return "ea_" + b.joinToString("") { "%02x".format(it) }
    }

    // ---- check-in ----

    /**
     * One check-in: report state, apply policy, install any offered update, run actions.
     * [followUp] allows one more check-in straight away (after a key rotation).
     */
    fun checkIn(followUp: Boolean = true) {
        ensureEnrolled()
        confirmSelfUpdate()
        flushOutbox()
        flushActions()
        val body = JSONObject()
            .put("info", info())
            .put("metrics", metrics())
            .put("packages", packageVersions())
            .put("health", Health.checks(context))
            .put("busy", false)
            .put("config", config.report())
            // Actions are journaled and acknowledged, so the server may hand
            // out an unacknowledged one again; the journal runs it once.
            .put("capabilities", JSONArray().put("action-ack"))
            .put("sent_at", isoTime(System.currentTimeMillis()))
        if (prefs.connFailedAttempts > 0) {
            // Tell the server how long it couldn't be reached, and why.
            body.put("connectivity", JSONObject()
                .put("since", isoTime(prefs.connFailedSince))
                .put("failed_attempts", prefs.connFailedAttempts)
                .put("last_error", prefs.connLastError))
        }
        // Readings from while the server was out of reach, a batch at a time.
        val backlog = JSONArray(prefs.backlog)
        val sending = minOf(backlog.length(), MAX_BACKLOG_PER_HEARTBEAT)
        if (sending > 0) body.put("backlog", JSONArray().apply { for (i in 0 until sending) put(backlog.get(i)) })
        val r = try {
            api().post("/api/v1/agent/heartbeat", body)
        } catch (e: Exception) {
            // The network failed, or something in between answered for the
            // server ("bad gateway"); an error of the server's own is neither.
            if (e !is java.io.IOException && !(e is ApiException && !e.server)) throw e
            if (prefs.connFailedAttempts == 0) prefs.connFailedSince = System.currentTimeMillis()
            prefs.connFailedAttempts = prefs.connFailedAttempts + 1
            prefs.connLastError = (e.message ?: e.javaClass.simpleName).take(300)
            keepReading(backlog, body)
            throw e
        }
        if (prefs.connFailedAttempts > 0) {
            prefs.connFailedAttempts = 0
            prefs.connLastError = ""
        }
        if (sending > 0) {
            val rest = JSONArray()
            for (i in sending until backlog.length()) rest.put(backlog.get(i))
            prefs.backlog = rest.toString()
        }
        prefs.heartbeatSeconds = r.optInt("heartbeat_interval_seconds", prefs.heartbeatSeconds)
        r.optJSONArray("managed_packages")?.let { a -> prefs.managedPackages = List(a.length()) { a.getString(it) } }
        r.optJSONObject("policy")?.let {
            prefs.disableDebugging = it.optBoolean("disable_debugging", true)
            prefs.blockUninstall = it.optBoolean("block_uninstall", true)
        }
        applyPolicy()
        if (isDeviceOwner) r.optJSONObject("config")?.let { config.apply(it) }
        refreshTrust()
        r.optJSONObject("update")?.let { Updater(context, this).apply(it) }
        r.optJSONArray("actions")?.let { a -> receiveActions(List(a.length()) { a.getJSONObject(it) }) }
        // Key rotation: save the new key, then check in with it, which
        // retires the old one on the server.
        val newKey = r.optString("new_device_key")
        if (newKey.isNotEmpty() && newKey != prefs.deviceKey) {
            prefs.deviceKey = newKey
            Log.i(TAG, "device key replaced")
            if (followUp) checkIn(followUp = false)
        }
    }

    /**
     * Takes the server's release root as soon as there is one, not only when
     * an update comes: from then on the server alone can't install anything.
     */
    private fun refreshTrust() {
        if (trustRefreshed) return
        try {
            releaseGate.refresh()
            trustRefreshed = true
        } catch (e: TrustException) {
            // It answered, with something this device refuses. Every update
            // asks again; asking at every check-in wouldn't help.
            trustRefreshed = true
            Log.w(TAG, "release trust refused: ${e.message}")
        } catch (e: Exception) {
            Log.w(TAG, "release trust not refreshed; will retry", e)
        }
    }

    fun applyPolicy() {
        if (!isDeviceOwner) return
        try {
            if (prefs.disableDebugging) dpm.addUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES)
            else dpm.clearUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES)
            for (pkg in prefs.managedPackages) {
                if (pkg != context.packageName && isInstalled(pkg)) dpm.setUninstallBlocked(admin, pkg, prefs.blockUninstall)
            }
            // Lets the agent read the hardware serial for the inventory (a device owner grants it itself).
            dpm.setPermissionGrantState(admin, context.packageName, android.Manifest.permission.READ_PHONE_STATE,
                DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED)
            if (Build.VERSION.SDK_INT >= 33) {
                // Let the foreground-service notification show without asking the user.
                dpm.setPermissionGrantState(admin, context.packageName, android.Manifest.permission.POST_NOTIFICATIONS,
                    DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED)
            }
        } catch (e: SecurityException) {
            Log.w(TAG, "could not apply policy", e)
        }
    }

    // ---- update reports ----

    fun report(deploymentId: String, releaseId: String, status: String, message: String = "") {
        val rep = JSONObject().put("deployment_id", deploymentId).put("release_id", releaseId)
            .put("status", status).put("message", message)
        try {
            api().post("/api/v1/agent/updates", rep)
        } catch (e: ApiException) {
            if (!e.refused) prefs.addToOutbox(rep) // server trouble, or not the server: retry later
        } catch (e: Exception) {
            prefs.addToOutbox(rep) // offline: retry later
        }
    }

    private fun flushOutbox() {
        // Each leaves the queue only once the server has it: a crash in
        // between sends one twice, which the server recognises.
        for (rep in prefs.outbox()) {
            try {
                api().post("/api/v1/agent/updates", rep)
            } catch (e: ApiException) {
                if (!e.refused) continue
                Log.w(TAG, "the server refused a queued update result; dropping it", e)
            } catch (e: Exception) {
                continue
            }
            prefs.removeFromOutbox(rep)
        }
    }

    /** After installing a new agent APK the process restarts; confirm or fail the update. */
    private fun confirmSelfUpdate() {
        val p = prefs.pendingSelfUpdate ?: return
        val ok = p.optString("version") == BuildConfig.VERSION_NAME
        prefs.addToOutbox(
            JSONObject().put("deployment_id", p.getString("deployment_id")).put("release_id", p.getString("release_id"))
                .put("status", if (ok) "succeeded" else "failed")
                .put("message", if (ok) "agent updated" else "agent still running ${BuildConfig.VERSION_NAME}")
        )
        prefs.pendingSelfUpdate = null // after queuing its outcome, so a crash can't lose it
    }

    /** Keeps one reading per 5 minutes while cut off, up to a day of them. */
    private fun keepReading(backlog: JSONArray, body: JSONObject) {
        val now = System.currentTimeMillis()
        if (backlog.length() > 0) {
            val last = backlog.getJSONObject(backlog.length() - 1).optLong("at_ms", 0L)
            if (now - last < 5 * 60_000L) return
        }
        backlog.put(JSONObject().put("at", isoTime(now)).put("at_ms", now)
            .put("health", body.optJSONArray("health") ?: JSONArray())
            .put("metrics", body.optJSONObject("metrics") ?: JSONObject()))
        val keep = JSONArray()
        val from = maxOf(0, backlog.length() - MAX_BACKLOG)
        for (i in from until backlog.length()) keep.put(backlog.get(i))
        prefs.backlog = keep.toString()
    }

    // ---- actions ----

    /** Journals, acknowledges and runs the actions of a check-in response (see ActionJournal). */
    private fun receiveActions(actions: List<JSONObject>) {
        val got = journal.receive(actions)
        if (got.ack.isNotEmpty()) {
            try {
                api().post("/api/v1/agent/actions/ack", ackBody(got.ack))
            } catch (e: ApiException) {
                if (e.status != 404) Log.w(TAG, "could not acknowledge actions; the server will hand them out again", e)
            } catch (e: Exception) {
                Log.w(TAG, "could not acknowledge actions; the server will hand them out again", e)
            }
        }
        for (a in got.run) runJournaled(a)
    }

    /**
     * Sends results not yet delivered; once per process, first settles what an
     * earlier one left unfinished; forgets old entries.
     */
    private fun flushActions() {
        if (!recovered) {
            recovered = true
            for (i in journal.interrupted()) {
                if (i.rerun) {
                    Log.i(TAG, "running an interrupted ${i.action.optString("type")} action again")
                    runJournaled(i.action)
                }
            }
            journal.notStarted().forEach { runJournaled(it) }
        }
        for ((id, r) in journal.unreported()) {
            if (sendResult(id, r)) journal.reported(id)
        }
        journal.prune()
    }

    private fun runJournaled(a: JSONObject) {
        val id = a.getString("id")
        if (!journal.start(id)) {
            sendResult(id, ActionJournal.Result("failed", "not run: the agent could not record it first", -1))
            return
        }
        runAction(a) { r ->
            journal.finish(id, r)
            if (sendResult(id, r)) journal.reported(id)
        }
    }

    /** True if the server has the result (or no longer knows the action: nobody to tell). */
    private fun sendResult(id: String, r: ActionJournal.Result): Boolean = try {
        api().post("/api/v1/agent/actions/$id/result",
            JSONObject().put("status", r.status).put("output", r.output).put("exit_code", r.exitCode))
        true
    } catch (e: ApiException) {
        Log.w(TAG, "action result for $id not accepted (${e.status})", e)
        e.refused
    } catch (e: Exception) {
        Log.w(TAG, "action result for $id not delivered; will retry", e)
        false
    }

    /**
     * Runs one action. [done] journals and sends its result; for a reboot,
     * restart or wipe that happens before the action takes effect.
     */
    private fun runAction(a: JSONObject, done: (ActionJournal.Result) -> Unit) {
        fun result(status: String, output: String, code: Int = 0) = done(ActionJournal.Result(status, output, code))
        when (a.getString("type")) {
            "reboot" -> {
                if (!isDeviceOwner) return run { result("rejected", "agent is not device owner", -1) }
                result("succeeded", "rebooting")
                dpm.reboot(admin)
            }
            "restart-agent" -> {
                result("succeeded", "restarting agent")
                AgentService.restart(context)
            }
            "lock" -> {
                if (!isDeviceOwner) return run { result("rejected", "agent is not device owner", -1) }
                dpm.lockNow()
                result("succeeded", "screen locked")
            }
            "wipe" -> {
                if (!isDeviceOwner) return run { result("rejected", "agent is not device owner", -1) }
                // The server only queues a wipe whose confirmation names this device;
                // check again so a mix-up can never wipe the wrong one.
                val args = a.optJSONArray("args")
                val confirmed = args != null && (0 until args.length()).any { args.getString(it) == "confirm=${prefs.deviceId}" }
                if (!confirmed) return run { result("rejected", "wipe needs confirm=<this device's ID>", -1) }
                result("succeeded", "factory reset starting")
                if (Build.VERSION.SDK_INT >= 34) dpm.wipeDevice(0) else dpm.wipeData(0)
            }
            "netcheck" -> {
                val (report, ok) = NetCheck.run(context, prefs.serverUrl ?: "")
                result(if (ok) "succeeded" else "failed", report, if (ok) 0 else 1)
            }
            else -> result("rejected", "action ${a.getString("type")} is not supported on Android", -1)
        }
    }

    // ---- licensing ----

    /**
     * Requests a license for [callerPackage] (identified by the provider from
     * its Binder UID). The request is signed by the hardware key, which the
     * server checks against the key attested at enrollment.
     */
    fun requestLicense(callerPackage: String, callerSigner: String, appKeyJwk: JSONObject?): JSONObject {
        ensureEnrolled()
        val api = api()
        val challenge = api.post("/api/v1/agent/challenge", null, auth = false).getString("challenge")
        val jkt = appKeyJwk?.let { thumbprint(it) } ?: ""
        val input = "armada-license-request-v1\n${prefs.deviceId}\n$challenge\n$callerPackage\n$callerSigner\n$jkt\n"
        val sig = Base64.encodeToString(HardwareKey.sign(input.toByteArray()), Base64.NO_WRAP)
        val body = JSONObject()
            .put("app_package", callerPackage)
            .put("app_signer", callerSigner)
            .put("challenge", challenge)
            .put("signature", sig)
        if (appKeyJwk != null) body.put("app_key_jwk", appKeyJwk)
        return api.post("/api/v1/agent/license", body)
    }

    // ---- device facts ----

    fun isInstalled(pkg: String): Boolean = try {
        context.packageManager.getPackageInfo(pkg, 0); true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }

    fun installedVersion(pkg: String): Pair<String, Long>? = try {
        val pi = context.packageManager.getPackageInfo(pkg, 0)
        (pi.versionName ?: "") to pi.longVersionCode
    } catch (e: PackageManager.NameNotFoundException) {
        null
    }

    private fun packageVersions(): JSONObject {
        val out = JSONObject().put(context.packageName, BuildConfig.VERSION_NAME)
        for (pkg in prefs.managedPackages) installedVersion(pkg)?.let { out.put(pkg, it.first) }
        return out
    }

    private fun deviceName(): String = "${Build.MANUFACTURER} ${Build.MODEL}".trim()

    private fun info(): JSONObject = JSONObject()
        .put("hostname", deviceName())
        .put("os", "android")
        .put("arch", goArch(Build.SUPPORTED_ABIS.firstOrNull().orEmpty()))
        .put("kernel", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}, patch ${Build.VERSION.SECURITY_PATCH})")
        .put("agent_version", BuildConfig.VERSION_NAME)
        .put("ips", JSONArray(localIps()))
        .put("serial", serial())

    // The hardware serial, for the inventory. Since Android 10 only privileged apps and the device owner
    // may read it; as device owner the agent grants itself READ_PHONE_STATE (applyPolicy). Without that
    // (not provisioned as owner), the call throws and no serial is reported.
    @SuppressLint("MissingPermission", "HardwareIds")
    private fun serial(): String = try {
        val s = Build.getSerial()
        if (s.isNullOrBlank() || s == Build.UNKNOWN) "" else s
    } catch (e: SecurityException) {
        ""
    }

    private fun metrics(): JSONObject {
        val mem = ActivityManager.MemoryInfo().also { context.getSystemService(ActivityManager::class.java).getMemoryInfo(it) }
        val fs = StatFs(Environment.getDataDirectory().path)
        return JSONObject()
            .put("uptime_seconds", SystemClock.elapsedRealtime() / 1000)
            .put("num_cpu", Runtime.getRuntime().availableProcessors())
            .put("mem_total_bytes", mem.totalMem)
            .put("mem_available_bytes", mem.availMem)
            .put("disk_total_bytes", fs.totalBytes)
            .put("disk_free_bytes", fs.availableBytes)
            .put("disk_used_bytes", fs.totalBytes - fs.freeBytes)
    }

    private fun localIps(): List<String> = runCatching {
        NetworkInterface.getNetworkInterfaces().toList()
            .filter { it.isUp && !it.isLoopback }
            .flatMap { it.inetAddresses.toList() }
            .filter { it is Inet4Address || !it.isLinkLocalAddress }
            .mapNotNull { it.hostAddress?.substringBefore('%') }
            .sorted()
    }.getOrDefault(emptyList())

    companion object {
        const val TAG = "ArmadaAgent"

        // Holds only the application context, so this cannot leak an Activity.
        @SuppressLint("StaticFieldLeak")
        @Volatile private var instance: Agent? = null

        fun get(context: Context): Agent =
            instance ?: synchronized(this) { instance ?: Agent(context.applicationContext).also { instance = it } }

        fun goArch(abi: String) = when (abi) {
            "arm64-v8a" -> "arm64"
            "armeabi-v7a", "armeabi" -> "arm"
            "x86_64" -> "amd64"
            "x86" -> "386"
            else -> abi
        }

        /** RFC 7638 thumbprint of an EC JWK, matching the server's computation. */
        fun thumbprint(jwk: JSONObject): String {
            val canon = "{\"crv\":\"${jwk.getString("crv")}\",\"kty\":\"${jwk.getString("kty")}\"," +
                "\"x\":\"${jwk.getString("x")}\",\"y\":\"${jwk.getString("y")}\"}"
            val sum = MessageDigest.getInstance("SHA-256").digest(canon.toByteArray())
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(sum)
        }

        fun sha256Hex(b: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
    }
}

/** RFC 3339 UTC time for a Unix time in milliseconds. */
internal fun isoTime(ms: Long): String {
    val f = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", java.util.Locale.US)
    f.timeZone = java.util.TimeZone.getTimeZone("UTC")
    return f.format(java.util.Date(ms))
}

private const val MAX_BACKLOG_PER_HEARTBEAT = 100
private const val MAX_BACKLOG = 24 * 12 // a day: SharedPreferences is no place for more
