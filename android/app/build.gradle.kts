import java.io.File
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
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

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

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all { test ->
                val strictBugs = providers.gradleProperty("stitchStrictBugs").orNull?.trim()
                    ?: System.getenv("STITCH_E2E_STRICT_BUGS")?.trim()
                if (!strictBugs.isNullOrEmpty()) {
                    test.systemProperty("stitch.strictBugs", strictBugs)
                }

                val artifactDir = providers.gradleProperty("stitchArtifactDir").orNull?.trim()
                    ?: System.getenv("STITCH_E2E_ARTIFACT_DIR")?.trim()
                if (!artifactDir.isNullOrEmpty()) {
                    test.systemProperty("stitch.artifactDir", artifactDir)
                }

                val nativeJniDir = providers.gradleProperty("stitchNativeJniDir").orNull?.trim()
                    ?: System.getenv("STITCH_ANDROID_NATIVE_JNI_DIR")?.trim()
                if (!nativeJniDir.isNullOrEmpty()) {
                    test.systemProperty("stitch.nativeJniDir", nativeJniDir)
                    val existingLibPath = test.systemProperties["java.library.path"]?.toString()
                    val combinedLibPath = if (existingLibPath.isNullOrBlank()) {
                        nativeJniDir
                    } else {
                        "$nativeJniDir${File.pathSeparator}$existingLibPath"
                    }
                    test.systemProperty("java.library.path", combinedLibPath)
                }
            }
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
// AndroidX and Robolectric are strictly test-only dependencies.
dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.14.1")
    testImplementation("androidx.test:core:1.6.1")
    testImplementation("androidx.test.ext:junit:1.2.1")

    androidTestImplementation("androidx.test:core:1.6.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:rules:1.6.1")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
}
