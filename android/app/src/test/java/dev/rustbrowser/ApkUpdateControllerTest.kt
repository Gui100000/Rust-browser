package dev.rustbrowser

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.provider.Settings
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ApkUpdateControllerTest {

    @After
    fun tearDown() {
        ApkInstallStatusReceiver.setActiveListener(null)
    }

    @Test
    fun canRequestPackageInstallsGatingBuildsUnknownSourcesSettingsIntent() {
        val context: Context = RuntimeEnvironment.getApplication()
        val controller = ApkUpdateController(
            context = context,
            canRequestPackageInstallsProvider = { false }
        )

        val tempApk = File(context.cacheDir, "test-gated-update.apk").apply {
            writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x01, 0x02))
        }

        val result = controller.installVerifiedApk(tempApk)
        assertTrue(result is ApkInstallHandoffResult.PermissionRequired)
        val required = result as ApkInstallHandoffResult.PermissionRequired
        assertEquals(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, required.settingsIntent.action)
        assertEquals("package:${context.packageName}", required.settingsIntent.dataString)
        assertTrue(required.userMessage.contains("Settings"))
        assertFalse(required.userMessage.contains("STATUS_"))
        tempApk.delete()
    }

    @Test
    fun installVerifiedApkStreamsBytesIntoPackageInstallerSessionAndCommits() {
        val context: Context = RuntimeEnvironment.getApplication()
        val controller = ApkUpdateController(
            context = context,
            canRequestPackageInstallsProvider = { true }
        )

        val payload = ByteArray(16_384) { idx -> (idx % 251).toByte() }
        val tempApk = File(context.cacheDir, "test-verified-update.apk").apply {
            writeBytes(payload)
        }

        val result = controller.installVerifiedApk(tempApk)
        assertTrue("Expected SessionCommitted, got $result", result is ApkInstallHandoffResult.SessionCommitted)
        val committed = result as ApkInstallHandoffResult.SessionCommitted
        assertTrue(committed.sessionId > 0)
        tempApk.delete()
    }

    @Test
    fun installStatusReceiverHandlesPendingUserActionSuccessAndFailureTransitions() {
        val context: Context = RuntimeEnvironment.getApplication()
        val receiver = ApkInstallStatusReceiver()
        val events = mutableListOf<ApkInstallStatusEvent>()
        ApkInstallStatusReceiver.setActiveListener { event -> events.add(event) }

        val stagedApk = File(context.cacheDir, "staged-receiver-test.apk").apply {
            writeBytes(byteArrayOf(1, 2, 3, 4))
        }

        // 1. STATUS_PENDING_USER_ACTION preserves staged APK and delivers confirmation Intent.
        val confirmIntent = Intent("android.content.pm.action.CONFIRM_INSTALL")
        val pendingBroadcast = Intent(ApkInstallStatusReceiver.ACTION_INSTALL_STATUS).apply {
            putExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_PENDING_USER_ACTION)
            putExtra(Intent.EXTRA_INTENT, confirmIntent)
            putExtra(ApkInstallStatusReceiver.EXTRA_STAGED_APK_PATH, stagedApk.absolutePath)
        }
        receiver.onReceive(context, pendingBroadcast)
        assertEquals(1, events.size)
        assertTrue(events[0] is ApkInstallStatusEvent.PendingUserAction)
        assertEquals(
            "android.content.pm.action.CONFIRM_INSTALL",
            (events[0] as ApkInstallStatusEvent.PendingUserAction).confirmIntent.action
        )
        assertTrue("Staged APK should remain until install finishes", stagedApk.exists())

        // 2. STATUS_SUCCESS deletes staged APK and reports plain-language success.
        val successBroadcast = Intent(ApkInstallStatusReceiver.ACTION_INSTALL_STATUS).apply {
            putExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_SUCCESS)
            putExtra(ApkInstallStatusReceiver.EXTRA_STAGED_APK_PATH, stagedApk.absolutePath)
        }
        receiver.onReceive(context, successBroadcast)
        assertEquals(2, events.size)
        assertTrue(events[1] is ApkInstallStatusEvent.Success)
        assertFalse("Staged APK must be deleted after STATUS_SUCCESS", stagedApk.exists())

        // 3. Failure status deletes staged APK and returns plain-language error copy.
        val failedApk = File(context.cacheDir, "staged-receiver-fail.apk").apply {
            writeBytes(byteArrayOf(9, 8, 7))
        }
        val conflictBroadcast = Intent(ApkInstallStatusReceiver.ACTION_INSTALL_STATUS).apply {
            putExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE_CONFLICT)
            putExtra(ApkInstallStatusReceiver.EXTRA_STAGED_APK_PATH, failedApk.absolutePath)
        }
        receiver.onReceive(context, conflictBroadcast)
        assertEquals(3, events.size)
        val failure = events[2] as ApkInstallStatusEvent.Failure
        assertEquals(PackageInstaller.STATUS_FAILURE_CONFLICT, failure.statusCode)
        assertTrue(failure.userMessage.contains("signature"))
        assertFalse(failure.userMessage.contains("STATUS_FAILURE"))
        assertFalse("Staged APK must be deleted after install failure", failedApk.exists())
    }

    @Test
    fun parseUpdateCheckResultHandlesValidUpToDateUnsupportedAndPolicyDenied() {
        val unsupported = parseUpdateCheckResult(BrowserFfiBridge.FFI_ERR_UNSUPPORTED, null)
        assertTrue(unsupported is ParsedUpdateCheck.Error)
        assertTrue((unsupported as ParsedUpdateCheck.Error).message.contains("not included"))

        val denied = parseUpdateCheckResult(BrowserFfiBridge.FFI_ERR_POLICY_DENIED, null)
        assertTrue(denied is ParsedUpdateCheck.Error)
        assertTrue((denied as ParsedUpdateCheck.Error).message.contains("verification"))

        val upToDate = parseUpdateCheckResult(
            BrowserFfiBridge.FFI_OK,
            """{"status":"up_to_date","current_version":"0.2.0","key_id":"release-2026"}"""
        )
        assertTrue(upToDate is ParsedUpdateCheck.UpToDate)
        assertEquals("0.2.0", (upToDate as ParsedUpdateCheck.UpToDate).currentVersion)

        val sha = "a".repeat(64)
        val available = parseUpdateCheckResult(
            BrowserFfiBridge.FFI_OK,
            """{"status":"update_available","version":"0.3.0","channel":"stable","url":"https://github.com/Gui100000/Rust-browser/releases/download/v0.3.0/app.apk","sha256":"$sha","size_bytes":1048576}"""
        )
        assertTrue(available is ParsedUpdateCheck.UpdateAvailable)
        val info = available as ParsedUpdateCheck.UpdateAvailable
        assertEquals("0.3.0", info.version)
        assertEquals(1048576L, info.sizeBytes)
        assertNotNull(info.url)
    }
}
