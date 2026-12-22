package dev.armada.agent

import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.PersistableBundle

/**
 * Stands in for Android's setup wizard in the emulator test: adb can't scan
 * a QR code, so it sends the code's admin extras as strings, and they go
 * through the same code as the real ones.
 */
class TestProvisioningReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val extras = PersistableBundle()
        for (k in listOf("server_url", "enrollment_token", "release_root")) intent.getStringExtra(k)?.let { extras.putString(k, it) }
        AdminReceiver.saveProvisioningExtras(context,
            Intent().putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras))
        AgentService.start(context)
    }
}
