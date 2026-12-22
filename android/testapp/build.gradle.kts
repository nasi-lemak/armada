// An empty app for the emulator test to install and update. Not shipped.
plugins {
    id("com.android.application")
}

android {
    namespace = "dev.armada.testapp"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.armada.testapp"
        minSdk = 29
        targetSdk = 35
        versionCode = (findProperty("armadaVersionCode") as String? ?: "1").toInt()
        versionName = findProperty("armadaVersionName") as String? ?: "1.0.0"
    }
}
