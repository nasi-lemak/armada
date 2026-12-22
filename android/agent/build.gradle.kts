plugins {
    id("com.android.application")
}

android {
    // Change applicationId to your own namespace (e.g. com.yourco.fleet.agent)
    // and pass the same value to armada-server -android-agent-package.
    namespace = "dev.armada.agent"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.armada.agent"
        minSdk = 29
        targetSdk = 35
        // For a release: ./gradlew ... -ParmadaVersionCode=2 -ParmadaVersionName=1.0.1
        versionCode = (findProperty("armadaVersionCode") as String? ?: "1").toInt()
        versionName = findProperty("armadaVersionName") as String? ?: "1.0.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        // The release build as customers get it (shrunk), plus what the
        // emulator test needs (src/emulator): plain HTTP to localhost, and a
        // way to hand over what the setup QR code holds. Never ship it.
        create("emulator") {
            initWith(getByName("release"))
            signingConfig = signingConfigs.getByName("debug")
            matchingFallbacks += "release"
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        buildConfig = true
    }
}

// Android Gradle plugin 9 compiles Kotlin itself (built-in Kotlin), so the
// org.jetbrains.kotlin.android plugin is not applied here.
kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20260814")
    // Ed25519 verification of release signatures (not in the platform before Android 13).
    implementation("com.google.crypto.tink:tink-android:1.24.0")
}
