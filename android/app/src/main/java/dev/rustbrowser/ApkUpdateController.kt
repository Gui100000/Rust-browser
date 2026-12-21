package dev.rustbrowser

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.lang.ref.WeakReference

/**
 * Parsed result from `browser_app_check_update_json`.
 */
internal sealed class ParsedUpdateCheck {
    data class UpToDate(val currentVersion: String) : ParsedUpdateCheck()

    data class UpdateAvailable(
        val version: String,
        val channel: String,
        val url: String,
        val sha256: String,
        val sizeBytes: Long
    ) : ParsedUpdateCheck()

    data class Error(val message: String) : ParsedUpdateCheck()
}

/**
 * Outcome of initiating a Pure-Android-SDK [PackageInstaller.Session] handoff.
 */
internal sealed class ApkInstallHandoffResult {
    data class PermissionRequired(
        val settingsIntent: Intent,
        val userMessage: String
    ) : ApkInstallHandoffResult()

    data class SessionCommitted(val sessionId: Int) : ApkInstallHandoffResult()

    data class Failed(val userMessage: String) : ApkInstallHandoffResult()
}

/**
 * Status transition delivered by [ApkInstallStatusReceiver] after committing a
 * [PackageInstaller.Session].
 */
internal sealed class ApkInstallStatusEvent {
    data class PendingUserAction(
        val confirmIntent: Intent,
        val userMessage: String
    ) : ApkInstallStatusEvent()

    data class Success(val userMessage: String) : ApkInstallStatusEvent()

    data class Failure(
        val statusCode: Int,
        val userMessage: String
    ) : ApkInstallStatusEvent()
}

internal fun interface ApkInstallStatusListener {
    fun onInstallStatus(event: ApkInstallStatusEvent)
}

/**
 * Parses the JSON payload returned by `browser_app_check_update_json` into a typed outcome with
 * plain-language error messages.
 */
internal fun parseUpdateCheckResult(status: Int, json: String?): ParsedUpdateCheck {
    if (status == BrowserFfiBridge.FFI_ERR_UNSUPPORTED) {
        return ParsedUpdateCheck.Error("In-app updates are not included in this build.")
    }
    if (status == BrowserFfiBridge.FFI_ERR_POLICY_DENIED) {
        return ParsedUpdateCheck.Error(
            "Update verification could not be completed. Check your connection or release signing configuration."
        )
    }
    if (status != BrowserFfiBridge.FFI_OK || json.isNullOrBlank()) {
        return ParsedUpdateCheck.Error(
            "Couldn't check for updates right now. ${formatFfiStatusMessage(status)}"
        )
    }
    return try {
        val obj = JSONObject(json)
        when (obj.optString("status")) {
            "up_to_date" -> ParsedUpdateCheck.UpToDate(
                currentVersion = obj.optString("current_version", "")
            )
            "update_available" -> {
                val version = obj.optString("version", "").trim()
                val url = obj.optString("url", "").trim()
                val sha256 = obj.optString("sha256", "").trim()
                val sizeBytes = obj.optLong("size_bytes", 0L)
                val channel = obj.optString("channel", "stable").trim()
                if (version.isEmpty() || url.isEmpty() || sha256.length != 64 || sizeBytes <= 0L) {
                    ParsedUpdateCheck.Error("The update details were incomplete. Update canceled for your safety.")
                } else {
                    ParsedUpdateCheck.UpdateAvailable(
                        version = version,
                        channel = channel,
                        url = url,
                        sha256 = sha256,
                        sizeBytes = sizeBytes
                    )
                }
            }
            else -> ParsedUpdateCheck.Error("Couldn't read update details. Please try again later.")
        }
    } catch (_: Throwable) {
        ParsedUpdateCheck.Error("Couldn't read update details. Please try again later.")
    }
}

/**
 * Formats a [PackageInstaller] status code into clear, plain-language user feedback without
 * exposing raw enum identifiers or debug formatting.
 */
internal fun formatPackageInstallerStatusMessage(statusCode: Int): String = when (statusCode) {
    PackageInstaller.STATUS_PENDING_USER_ACTION ->
        "Confirm the update prompt from Android to finish installing."
    PackageInstaller.STATUS_SUCCESS ->
        "Rust-browser updated successfully."
    PackageInstaller.STATUS_FAILURE_ABORTED ->
        "Update canceled."
    PackageInstaller.STATUS_FAILURE_BLOCKED ->
        "Android blocked this update. Check your device security settings and try again."
    PackageInstaller.STATUS_FAILURE_CONFLICT ->
        "This update conflicts with the currently installed version. Make sure both builds use the same release signature."
    PackageInstaller.STATUS_FAILURE_INCOMPATIBLE ->
        "This update isn't compatible with your device."
    PackageInstaller.STATUS_FAILURE_INVALID ->
        "The update package wasn't valid and was discarded."
    PackageInstaller.STATUS_FAILURE_STORAGE ->
        "Not enough free storage space to install the update."
    else ->
        "Couldn't install the update. Please try again."
}

/**
 * Non-exported [BroadcastReceiver] that receives [PackageInstaller.Session.commit] status
 * callbacks for in-place APK upgrades.
 */
class ApkInstallStatusReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION_INSTALL_STATUS) {
            return
        }
        val statusCode = intent.getIntExtra(
            PackageInstaller.EXTRA_STATUS,
            PackageInstaller.STATUS_FAILURE
        )
        val stagedPath = intent.getStringExtra(EXTRA_STAGED_APK_PATH)

        val event: ApkInstallStatusEvent = when (statusCode) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirmIntent = extractConfirmationIntent(intent)
                if (confirmIntent != null) {
                    ApkInstallStatusEvent.PendingUserAction(
                        confirmIntent = confirmIntent,
                        userMessage = formatPackageInstallerStatusMessage(statusCode)
                    )
                } else {
                    deleteStagedApkSafely(stagedPath)
                    ApkInstallStatusEvent.Failure(
                        statusCode = PackageInstaller.STATUS_FAILURE,
                        userMessage = formatPackageInstallerStatusMessage(PackageInstaller.STATUS_FAILURE)
                    )
                }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                deleteStagedApkSafely(stagedPath)
                ApkInstallStatusEvent.Success(
                    userMessage = formatPackageInstallerStatusMessage(statusCode)
                )
            }
            else -> {
                deleteStagedApkSafely(stagedPath)
                ApkInstallStatusEvent.Failure(
                    statusCode = statusCode,
                    userMessage = formatPackageInstallerStatusMessage(statusCode)
                )
            }
        }

        val listener = activeListener?.get()
        if (listener != null) {
            listener.onInstallStatus(event)
        } else if (event is ApkInstallStatusEvent.PendingUserAction) {
            val launchIntent = Intent(event.confirmIntent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            try {
                context.startActivity(launchIntent)
            } catch (_: Throwable) {
                // Ignore if background activity start is disallowed; user can retry from settings.
            }
        }
    }

    companion object {
        internal const val ACTION_INSTALL_STATUS = "dev.rustbrowser.ACTION_APK_INSTALL_STATUS"
        internal const val EXTRA_STAGED_APK_PATH = "dev.rustbrowser.EXTRA_STAGED_APK_PATH"

        @Volatile
        private var activeListener: WeakReference<ApkInstallStatusListener>? = null

        internal fun setActiveListener(listener: ApkInstallStatusListener?) {
            activeListener = listener?.let { WeakReference(it) }
        }

        @Suppress("DEPRECATION")
        internal fun extractConfirmationIntent(intent: Intent): Intent? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
            } else {
                intent.getParcelableExtra(Intent.EXTRA_INTENT)
            }

        private fun deleteStagedApkSafely(path: String?) {
            if (path.isNullOrBlank()) return
            try {
                File(path).delete()
            } catch (_: Throwable) {
                // Best-effort cleanup of app-private staged APK.
            }
        }
    }
}

/**
 * Pure-Android-SDK `PackageInstaller.Session` controller for verified in-place APK upgrades.
 *
 * Streams verified APK bytes directly from an app-private file into [PackageInstaller.Session]
 * without requiring `FileProvider`, AndroidX, or Google Play Services.
 */
internal class ApkUpdateController(
    private val context: Context,
    private val canRequestPackageInstallsProvider: () -> Boolean = {
        context.packageManager.canRequestPackageInstalls()
    }
) {

    fun canRequestPackageInstalls(): Boolean = try {
        canRequestPackageInstallsProvider()
    } catch (_: Throwable) {
        false
    }

    fun buildUnknownSourcesSettingsIntent(): Intent = Intent(
        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
        Uri.parse("package:${context.packageName}")
    )

    fun stagedApkFile(): File {
        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        return File(dir, "verified-update.apk")
    }

    /**
     * Streams a cryptographically verified [apkFile] directly into [PackageInstaller.Session]
     * and commits the session with an explicit [PendingIntent] targeting
     * [ApkInstallStatusReceiver].
     */
    fun installVerifiedApk(apkFile: File): ApkInstallHandoffResult {
        if (!canRequestPackageInstalls()) {
            return ApkInstallHandoffResult.PermissionRequired(
                settingsIntent = buildUnknownSourcesSettingsIntent(),
                userMessage = "Allow Rust-browser to install app updates in Android Settings, then try again."
            )
        }
        if (!apkFile.isFile || apkFile.length() <= 0L) {
            return ApkInstallHandoffResult.Failed(
                userMessage = "The verified update file is missing. Please check for updates again."
            )
        }

        val packageInstaller = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(apkFile.length())
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            }
        }

        var sessionId = -1
        var session: PackageInstaller.Session? = null
        return try {
            sessionId = packageInstaller.createSession(params)
            session = packageInstaller.openSession(sessionId)

            session.openWrite(SESSION_ENTRY_NAME, 0L, apkFile.length()).use { outStream ->
                FileInputStream(apkFile).use { inStream ->
                    val buffer = ByteArray(STREAM_BUFFER_BYTES)
                    while (true) {
                        val read = inStream.read(buffer)
                        if (read <= 0) break
                        outStream.write(buffer, 0, read)
                    }
                }
                session.fsync(outStream)
            }

            val callbackIntent = Intent(context, ApkInstallStatusReceiver::class.java).apply {
                action = ApkInstallStatusReceiver.ACTION_INSTALL_STATUS
                putExtra(ApkInstallStatusReceiver.EXTRA_STAGED_APK_PATH, apkFile.absolutePath)
            }
            val pendingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val pendingIntent = PendingIntent.getBroadcast(
                context,
                sessionId,
                callbackIntent,
                pendingFlags
            )
            session.commit(pendingIntent.intentSender)
            ApkInstallHandoffResult.SessionCommitted(sessionId)
        } catch (_: Throwable) {
            if (session != null) {
                try {
                    session.abandon()
                } catch (_: Throwable) {
                    // Ignore abandon errors after failure.
                }
            } else if (sessionId >= 0) {
                try {
                    packageInstaller.abandonSession(sessionId)
                } catch (_: Throwable) {
                    // Ignore abandon errors after failure.
                }
            }
            apkFile.delete()
            ApkInstallHandoffResult.Failed(
                userMessage = "Couldn't hand off the verified update to Android Installer. Please try again."
            )
        } finally {
            try {
                session?.close()
            } catch (_: Throwable) {
                // Ignore close errors.
            }
        }
    }

    companion object {
        private const val SESSION_ENTRY_NAME = "rust-browser-update.apk"
        private const val STREAM_BUFFER_BYTES = 8 * 1024
    }
}
