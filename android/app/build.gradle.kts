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

val legalStagingDir = providers.gradleProperty("rustBrowserLegalDir")
    .orNull
    ?.trim()
    ?.takeIf { it.isNotEmpty() }
    ?.let { file(it) }
    ?: file("legal-staging")
val requireStagedLegal = providers.gradleProperty("rustBrowserRequireStagedLegal")
    .orNull
    ?.trim()
    ?.equals("true", ignoreCase = true)
    ?: false
val generatedLegalAssetsDir = layout.buildDirectory.dir("generated/legalAssets")
val repoRootDir = rootProject.projectDir.parentFile

val prepareLegalAssets = tasks.register("prepareLegalAssets") {
    val outDirProvider = generatedLegalAssetsDir
    outputs.dir(outDirProvider)
    doLast {
        val legalOutDir = outDirProvider.get().asFile.resolve("legal")
        legalOutDir.mkdirs()

        fun copyOrFail(targetName: String, stagedFile: File, fallbackFile: File?, fallbackText: String?) {
            val dest = legalOutDir.resolve(targetName)
            when {
                stagedFile.isFile && stagedFile.length() > 0L -> stagedFile.copyTo(dest, overwrite = true)
                requireStagedLegal -> throw GradleException(
                    "Missing or empty required CI-staged legal asset: ${stagedFile.absolutePath}"
                )
                fallbackFile != null && fallbackFile.isFile && fallbackFile.length() > 0L -> {
                    fallbackFile.copyTo(dest, overwrite = true)
                }
                fallbackText != null -> dest.writeText(fallbackText, Charsets.UTF_8)
                else -> throw GradleException(
                    "Unable to resolve legal asset `$targetName` from ${stagedFile.absolutePath}"
                )
            }
        }

        copyOrFail(
            targetName = "LICENSE",
            stagedFile = legalStagingDir.resolve("LICENSE"),
            fallbackFile = repoRootDir.resolve("LICENSE"),
            fallbackText = null
        )
        copyOrFail(
            targetName = "THIRD_PARTY_LICENSES.txt",
            stagedFile = legalStagingDir.resolve("THIRD_PARTY_LICENSES.txt"),
            fallbackFile = repoRootDir.resolve("THIRD_PARTY_LICENSES.md"),
            fallbackText = null
        )
        copyOrFail(
            targetName = "NOTICE",
            stagedFile = legalStagingDir.resolve("NOTICE"),
            fallbackFile = repoRootDir.resolve("NOTICE"),
            fallbackText = "THIRD-PARTY NOTICES\n===================\n\n" +
                "Local development build. Full upstream NOTICE attributions are generated during CI release and prerelease builds.\n"
        )
    }
}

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
        getByName("main") {
            assets.directories.add(generatedLegalAssetsDir.get().asFile.path)
        }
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

tasks.matching {
    it.name == "preBuild" || (it.name.startsWith("merge") && it.name.endsWith("Assets"))
}.configureEach {
    dependsOn(prepareLegalAssets)
}
