package com.gtfostudios.papzmobile.update

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Google Play distribution flavor stub.
 * Intentionally contains ZERO PackageInstaller, APK download, or REQUEST_INSTALL_PACKAGES code
 * so Play Store static analysis verifies 100% policy compliance.
 */
object AppUpdater {
    const val isSupported: Boolean = false

    private val _status = MutableStateFlow<UpdateStatus>(UpdateStatus.Idle)
    val status: StateFlow<UpdateStatus> = _status.asStateFlow()

    fun effectiveFeedUrl(customUrl: String): String = ""

    fun resetStatus() {}

    fun init(context: Context, notificationsEnabled: Boolean) {}

    fun syncNotificationChannel(context: Context, enabled: Boolean) {}

    fun pruneCachedApks(context: Context) {}

    suspend fun checkForUpdate(customFeedUrl: String): Result<UpdateInfo?> = Result.success(null)

    suspend fun autoCheckAndInstall(context: Context, customFeedUrl: String) {}

    suspend fun downloadAndInstall(context: Context, info: UpdateInfo) {}

    fun resumePendingInstall(context: Context) {}
}
