import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
}

val appVersionCode = providers.gradleProperty("rustBrowserVersionCode")
    .orNull
    ?.trim()
    ?.toIntOrNull()
    ?.takeIf { it > 0 }
    ?: 1
val appVersionName = providers.gradleProperty("rustBrowserVersionName")
    .orNull
    ?.trim()
    ?.takeIf { it.isNotEmpty() }
    ?: "0.1.0"

val keystorePath = providers.gradleProperty("androidKeystorePath").orNull?.trim()
    ?: System.getenv("ANDROID_KEYSTORE_PATH")?.trim()
val keystorePassword = providers.gradleProperty("androidKeystorePassword").orNull
    ?: System.getenv("ANDROID_KEYSTORE_PASSWORD")
val keyAliasName = providers.gradleProperty("androidKeyAlias").orNull?.trim()
    ?: System.getenv("ANDROID_KEY_ALIAS")?.trim()
val keyPasswordValue = providers.gradleProperty("androidKeyPassword").orNull
    ?: System.getenv("ANDROID_KEY_PASSWORD")
val hasReleaseSigning = !keystorePath.isNullOrEmpty() &&
    file(keystorePath).isFile &&
    !keystorePassword.isNullOrEmpty() &&
    !keyAliasName.isNullOrEmpty() &&
    !keyPasswordValue.isNullOrEmpty()

android {
    namespace = "dev.rustbrowser"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.rustbrowser"
        minSdk = 26
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersionName

        ndk {
            abiFilters += listOf("arm64-v8a")
        }

        externalNativeBuild {
            cmake {
                cFlags += listOf("-std=c99", "-Wall", "-Wextra", "-Werror")
            }
        }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(keystorePath!!)
                storePassword = keystorePassword
                keyAlias = keyAliasName
                keyPassword = keyPasswordValue
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        debug {
            isDebuggable = true
        }
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    useLibrary("android.test.runner")
    useLibrary("android.test.base")

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                System.getProperty("rustbrowser.e2e.screenshotDir")?.let { dir ->
                    it.systemProperty("rustbrowser.e2e.screenshotDir", dir)
                }
            }
        }
    }

    sourceSets {
        getByName("test") {
            java.directories.add("src/sharedTest/java")
            kotlin.directories.add("src/sharedTest/java")
        }
        getByName("androidTest") {
            java.directories.add("src/sharedTest/java")
            kotlin.directories.add("src/sharedTest/java")
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

// Pure Android SDK stdlib + Kotlin stdlib only at runtime:
// zero telemetry, zero proprietary Google Play Services dependencies.
dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.14.1")
    androidTestImplementation("junit:junit:4.13.2")
}
