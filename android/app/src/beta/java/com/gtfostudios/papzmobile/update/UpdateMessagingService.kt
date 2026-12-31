package com.gtfostudios.papzmobile.update

import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.service.CompanionState

/**
 * Beta-only FCM data-message listener for instant update alerts.
 *
 * Security invariant: NEVER trusts or downloads any URL carried in the FCM push payload.
 * Treats `type=app_update` strictly as a wake-up trigger that re-fetches the pinned `version.json`
 * feed, verifies SHA-256, and posts a 1-tap download & install notification.
 */
class UpdateMessagingService : FirebaseMessagingService() {

    override fun onNewToken(token: String) {
        super.onNewToken(token)
        // Re-ensure topic subscription whenever FCM rotates the registration token.
        CompanionState.init(applicationContext)
        AppUpdater.syncNotificationChannel(applicationContext, CompanionState.snapshot().notifyUpdates)
    }

    override fun onMessageReceived(message: RemoteMessage) {
        super.onMessageReceived(message)
        val data = message.data
        if (data["type"] != "app_update") return

        CompanionState.init(applicationContext)
        val st = CompanionState.snapshot()
        if (!st.notifyUpdates) return

        val remoteCode = data["version_code"]?.toIntOrNull() ?: 0
        if (remoteCode in 1..BuildConfig.VERSION_CODE) {
            return
        }
        val remoteName = data["version_name"].orEmpty().trim()

        // If Wi-Fi pre-download is enabled or payload lacks a version label, let the worker fetch
        // the pinned manifest (and pre-download if on Wi-Fi) before posting. Otherwise post
        // immediately so the user gets sub-second notification latency, and tapping auto-fetches
        // the pinned manifest + verifies SHA-256 before installing.
        if (remoteName.isNotEmpty() && remoteCode > BuildConfig.VERSION_CODE && !st.wifiPreDownloadUpdates) {
            UpdateNotifier.notifyUpdateAvailable(
                context = applicationContext,
                versionName = remoteName,
                versionCode = remoteCode,
                predownloaded = false,
                force = true,
            )
        } else {
            UpdateCheckWorker.enqueueImmediateCheck(applicationContext, forceNotify = true)
        }
    }
}
