package com.gtfostudios.papzmobile.update

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.google.firebase.FirebaseApp
import com.google.firebase.messaging.FirebaseMessaging
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.security.Ipv4Cidr
import com.gtfostudios.papzmobile.security.KeystoreVault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.MessageDigest

/**
 * Beta-flavor universal in-app updater (compile-time excluded from the `play` flavor).
 *
 * Security invariants:
 * 1. Default feed points to universal GitHub Releases (`BuildConfig.DEFAULT_UPDATE_FEED_URL`).
 * 2. Cleartext HTTP is rejected for all public hosts (permitted ONLY for RFC1918 LAN / loopback
 *    so developers can test local builds with `papz-mobile serve-apk`).
 * 3. Mandatory fail-closed SHA-256 verification before handing the APK to PackageInstaller.
 */
object AppUpdater {
    const val isSupported: Boolean = true
    const val FCM_TOPIC_BETA_UPDATES: String = "papz_beta_updates"

    private val _status = MutableStateFlow<UpdateStatus>(UpdateStatus.Idle)
    val status: StateFlow<UpdateStatus> = _status.asStateFlow()

    @Volatile
    private var pendingInstallInfo: UpdateInfo? = null

    @Volatile
    private var pendingInstallApk: File? = null

    fun effectiveFeedUrl(customUrl: String): String =
        customUrl.trim().ifEmpty { BuildConfig.DEFAULT_UPDATE_FEED_URL }

    fun resetStatus() {
        _status.value = UpdateStatus.Idle
    }

    fun init(context: Context, notificationsEnabled: Boolean) {
        UpdateNotifier.ensureChannel(context)
        syncNotificationChannel(context, notificationsEnabled)
    }

    fun syncNotificationChannel(context: Context, enabled: Boolean) {
        val appCtx = context.applicationContext
        if (enabled) {
            UpdateCheckWorker.schedulePeriodic(appCtx)
        } else {
            UpdateCheckWorker.cancelPeriodic(appCtx)
            UpdateNotifier.cancel(appCtx)
        }

        // Only touch FirebaseMessaging when beta `google-services.json` was compiled in.
        if (BuildConfig.FCM_CONFIGURED) {
            runCatching {
                if (FirebaseApp.getApps(appCtx).isNotEmpty()) {
                    val fm = FirebaseMessaging.getInstance()
                    if (enabled) {
                        fm.subscribeToTopic(FCM_TOPIC_BETA_UPDATES)
                    } else {
                        fm.unsubscribeFromTopic(FCM_TOPIC_BETA_UPDATES)
                    }
                }
            }
        }
    }

    fun pruneCachedApks(context: Context) {
        val dir = File(context.cacheDir, "updates")
        if (!dir.isDirectory) return
        val keepName = "papz-beta-${BuildConfig.VERSION_CODE}.apk"
        dir.listFiles()?.forEach { f ->
            if ((f.name != keepName && f.name.endsWith(".apk")) || f.name.endsWith(".tmp")) {
                runCatching { f.delete() }
            }
        }
    }

    suspend fun checkForUpdate(customFeedUrl: String): Result<UpdateInfo?> = withContext(Dispatchers.IO) {
        _status.value = UpdateStatus.Checking
        runCatching {
            val feedUrl = effectiveFeedUrl(customFeedUrl)
            validateAllowedUrl(feedUrl)

            val manifestBody = fetchText(feedUrl)
            val json = JSONObject(manifestBody)
            val remoteCode = json.optInt("version_code", -1)
            val remoteName = json.optString("version_name").trim()
            val rawApkUrl = json.optString("apk_url").trim()
            val sha256 = json.optString("sha256").trim().lowercase()
            val sizeBytes = json.optLong("size_bytes", 0L)
            val notes = json.optString("release_notes", "").trim()

            require(remoteCode > 0 && remoteName.isNotEmpty()) {
                "Manifest missing valid version_code / version_name"
            }
            require(rawApkUrl.isNotEmpty()) { "Manifest missing apk_url" }
            require(sha256.length == 64 && sha256.all { it in '0'..'9' || it in 'a'..'f' }) {
                "Manifest missing valid 64-hex SHA-256 digest (fail-closed)"
            }

            val resolvedApkUrl = URI(feedUrl).resolve(rawApkUrl).toString()
            validateAllowedUrl(resolvedApkUrl)

            if (remoteCode <= BuildConfig.VERSION_CODE) {
                _status.value = UpdateStatus.UpToDate(BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE)
                null
            } else {
                val info = UpdateInfo(
                    versionCode = remoteCode,
                    versionName = remoteName,
                    apkUrl = resolvedApkUrl,
                    sha256 = sha256,
                    sizeBytes = sizeBytes,
                    releaseNotes = notes,
                )
                _status.value = UpdateStatus.Available(info)
                info
            }
        }.onFailure { err ->
            _status.value = UpdateStatus.Error(err.message ?: "Update check failed")
        }
    }

    suspend fun autoCheckAndInstall(context: Context, customFeedUrl: String) {
        UpdateNotifier.cancel(context)
        val info = checkForUpdate(customFeedUrl).getOrNull() ?: return
        downloadAndInstall(context, info)
    }

    /**
     * Background Wi-Fi pre-download helper: fetches and SHA-256 verifies the APK into cache
     * without launching PackageInstaller, so tapping the update notification installs instantly.
     */
    suspend fun preDownloadOnly(context: Context, info: UpdateInfo): Boolean = withContext(Dispatchers.IO) {
        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        val finalFile = File(updatesDir, "papz-beta-${info.versionCode}.apk")
        if (verifyExistingApk(finalFile, info.sha256)) {
            return@withContext true
        }
        val tmpFile = File(updatesDir, "papz-beta-${info.versionCode}.apk.tmp")
        return@withContext runCatching {
            validateAllowedUrl(info.apkUrl)
            val conn = openConnectionWithSafeRedirects(info.apkUrl)
            try {
                val code = conn.responseCode
                require(code in 200..299) { "HTTP $code" }
                val digest = MessageDigest.getInstance("SHA-256")
                conn.inputStream.use { input ->
                    FileOutputStream(tmpFile).use { output ->
                        val buf = ByteArray(16 * 1024)
                        while (true) {
                            val read = input.read(buf)
                            if (read <= 0) break
                            output.write(buf, 0, read)
                            digest.update(buf, 0, read)
                        }
                    }
                }
                val observedSha = digest.digest().joinToString("") { "%02x".format(it) }
                if (!KeystoreVault.constantTimeEquals(observedSha, info.sha256)) {
                    tmpFile.delete()
                    return@runCatching false
                }
                if (finalFile.exists()) finalFile.delete()
                if (!tmpFile.renameTo(finalFile)) {
                    tmpFile.copyTo(finalFile, overwrite = true)
                    tmpFile.delete()
                }
                true
            } finally {
                conn.disconnect()
            }
        }.onFailure {
            runCatching { tmpFile.delete() }
        }.getOrDefault(false)
    }

    suspend fun downloadAndInstall(context: Context, info: UpdateInfo) = withContext(Dispatchers.IO) {
        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        val tmpFile = File(updatesDir, "papz-beta-${info.versionCode}.apk.tmp")
        val finalFile = File(updatesDir, "papz-beta-${info.versionCode}.apk")
        try {
            // Fast-path: if already pre-downloaded on Wi-Fi, re-verify SHA-256 and install immediately.
            if (finalFile.isFile) {
                _status.value = UpdateStatus.Verifying(info)
                if (verifyExistingApk(finalFile, info.sha256)) {
                    UpdateNotifier.cancel(context)
                    triggerInstall(context, info, finalFile)
                    return@withContext
                } else {
                    runCatching { finalFile.delete() }
                }
            }

            validateAllowedUrl(info.apkUrl)
            _status.value = UpdateStatus.Downloading(info, 0, 0L, info.sizeBytes)

            val conn = openConnectionWithSafeRedirects(info.apkUrl)
            try {
                val code = conn.responseCode
                require(code in 200..299) { "APK download failed with HTTP $code" }
                val total = conn.contentLengthLong.takeIf { it > 0L } ?: info.sizeBytes
                val digest = MessageDigest.getInstance("SHA-256")
                var downloaded = 0L
                var lastPct = -1

                conn.inputStream.use { input ->
                    FileOutputStream(tmpFile).use { output ->
                        val buf = ByteArray(16 * 1024)
                        while (true) {
                            val read = input.read(buf)
                            if (read <= 0) break
                            output.write(buf, 0, read)
                            digest.update(buf, 0, read)
                            downloaded += read
                            val pct = if (total > 0L) ((downloaded * 100L) / total).toInt().coerceIn(0, 100) else 0
                            if (pct != lastPct) {
                                lastPct = pct
                                _status.value = UpdateStatus.Downloading(info, pct, downloaded, total)
                            }
                        }
                    }
                }

                // Mandatory fail-closed SHA-256 integrity check.
                _status.value = UpdateStatus.Verifying(info)
                val observedSha = digest.digest().joinToString("") { "%02x".format(it) }
                if (!KeystoreVault.constantTimeEquals(observedSha, info.sha256)) {
                    tmpFile.delete()
                    error("SHA-256 mismatch! Expected ${info.sha256.take(12)}..., got ${observedSha.take(12)}...")
                }

                if (finalFile.exists()) finalFile.delete()
                if (!tmpFile.renameTo(finalFile)) {
                    tmpFile.copyTo(finalFile, overwrite = true)
                    tmpFile.delete()
                }
            } finally {
                conn.disconnect()
            }

            UpdateNotifier.cancel(context)
            // Launch OS installer (or request Unknown App Sources permission and auto-resume).
            triggerInstall(context, info, finalFile)
        } catch (t: Throwable) {
            runCatching { tmpFile.delete() }
            _status.value = UpdateStatus.Error(t.message ?: "Update download failed")
        }
    }

    private fun verifyExistingApk(file: File, expectedSha256: String): Boolean {
        if (!file.isFile || file.length() <= 0L) return false
        return runCatching {
            val digest = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { input ->
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    digest.update(buf, 0, read)
                }
            }
            val observed = digest.digest().joinToString("") { "%02x".format(it) }
            KeystoreVault.constantTimeEquals(observed, expectedSha256)
        }.getOrDefault(false)
    }

    fun resumePendingInstall(context: Context) {
        val info = pendingInstallInfo ?: return
        val apk = pendingInstallApk ?: return
        if (!apk.isFile) {
            pendingInstallInfo = null
            pendingInstallApk = null
            return
        }
        if (context.packageManager.canRequestPackageInstalls()) {
            triggerInstall(context, info, apk)
        }
    }

    internal fun onInstallResult(status: Int, message: String?) {
        val info = pendingInstallInfo
        when (status) {
            PackageInstaller.STATUS_SUCCESS -> {
                pendingInstallApk?.let { runCatching { it.delete() } }
                pendingInstallInfo = null
                pendingInstallApk = null
                _status.value = UpdateStatus.Installed(info?.versionName ?: BuildConfig.VERSION_NAME)
            }
            PackageInstaller.STATUS_FAILURE_ABORTED -> {
                _status.value = if (info != null) {
                    UpdateStatus.Available(info)
                } else {
                    UpdateStatus.Idle
                }
            }
            PackageInstaller.STATUS_FAILURE_CONFLICT -> {
                _status.value = UpdateStatus.Error(
                    "Signing key mismatch with installed version. Uninstall old build first, then retry."
                )
            }
            PackageInstaller.STATUS_FAILURE_STORAGE -> {
                _status.value = UpdateStatus.Error("Not enough storage space to install update.")
            }
            PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> {
                _status.value = UpdateStatus.Error("APK is incompatible with this Android device.")
            }
            else -> {
                _status.value = UpdateStatus.Error(
                    message?.takeIf { it.isNotBlank() } ?: "Install failed (code $status)"
                )
            }
        }
    }

    private fun triggerInstall(context: Context, info: UpdateInfo, apkFile: File) {
        if (!context.packageManager.canRequestPackageInstalls()) {
            pendingInstallInfo = info
            pendingInstallApk = apkFile
            _status.value = UpdateStatus.NeedsInstallPermission(info, apkFile.absolutePath)
            val intent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            return
        }

        pendingInstallInfo = info
        pendingInstallApk = apkFile
        _status.value = UpdateStatus.Installing(info)

        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setSize(apkFile.length())
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }

        var session: PackageInstaller.Session? = null
        try {
            val sessionId = installer.createSession(params)
            session = installer.openSession(sessionId)
            FileInputStream(apkFile).use { input ->
                session.openWrite("papz-mobile-update.apk", 0L, apkFile.length()).use { output ->
                    input.copyTo(output, 16 * 1024)
                    session.fsync(output)
                }
            }
            val callbackIntent = Intent(context, InstallResultReceiver::class.java)
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val pendingIntent = PendingIntent.getBroadcast(context, sessionId, callbackIntent, flags)
            session.commit(pendingIntent.intentSender)
        } catch (t: Throwable) {
            runCatching { session?.abandon() }
            _status.value = UpdateStatus.Error("Installer session failed: ${t.message}")
        } finally {
            runCatching { session?.close() }
        }
    }

    private fun fetchText(urlStr: String): String {
        val conn = openConnectionWithSafeRedirects(urlStr)
        return try {
            val code = conn.responseCode
            require(code in 200..299) { "Feed returned HTTP $code" }
            conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun openConnectionWithSafeRedirects(initialUrl: String): HttpURLConnection {
        var currentUrl = initialUrl
        repeat(5) {
            validateAllowedUrl(currentUrl)
            val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 8000
                readTimeout = 20000
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "Papz/${BuildConfig.VERSION_NAME}")
                setRequestProperty("Accept", "application/json, application/vnd.android.package-archive, */*")
            }
            val code = conn.responseCode
            if (code in setOf(301, 302, 303, 307, 308)) {
                val loc = conn.getHeaderField("Location")
                    ?: error("HTTP $code redirect missing Location header")
                conn.disconnect()
                currentUrl = URI(currentUrl).resolve(loc).toString()
            } else {
                return conn
            }
        }
        error("Too many HTTP redirects while fetching update")
    }

    private fun validateAllowedUrl(rawUrl: String) {
        val uri = runCatching { URI(rawUrl) }.getOrNull() ?: error("Invalid URL: $rawUrl")
        val scheme = uri.scheme?.lowercase().orEmpty()
        val host = uri.host?.lowercase().orEmpty()
        require(host.isNotEmpty()) { "Update URL missing host" }
        when (scheme) {
            "https" -> return
            "http" -> {
                val isPrivateLan = host == "localhost" ||
                    Ipv4Cidr.parse(host)?.isPrivateOrLocal() == true
                require(isPrivateLan) {
                    "Cleartext HTTP is blocked for public hosts; use HTTPS or a private LAN IP"
                }
            }
            else -> error("Unsupported URL scheme '$scheme' (must be https or local LAN http)")
        }
    }
}
