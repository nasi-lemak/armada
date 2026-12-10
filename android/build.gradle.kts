plugins {
    id("com.android.application") version "9.5.3" apply false
    id("com.android.library") version "9.5.3" apply false
    // Not applied to the modules (the Android plugin has built-in Kotlin);
    // declared here to choose the Kotlin compiler version it uses.
    id("org.jetbrains.kotlin.android") version "2.5.0" apply false
}
