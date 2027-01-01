package com.gtfostudios.papzmobile.update

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.MainActivity
import com.gtfostudios.papzmobile.R

/**
 * Beta-only update notification helper.
 * Tapping the notification launches [MainActivity] with [EXTRA_AUTO_UPDATE] = true so the app
 * immediately fetches the pinned manifest, verifies SHA-256, and starts PackageInstaller.
 */
object UpdateNotifier {
    const val CHANNEL_ID = "papz_updates"
    const val NOTIFICATION_ID = 8470
    const val ACTION_AUTO_UPDATE = "com.gtfostudios.papzmobile.AUTO_UPDATE"
    const val EXTRA_AUTO_UPDATE = "extra_auto_update"
    private const val PREFS_NAME = "papz_update_notifier"
    private const val KEY_LAST_NOTIFIED_CODE = "last_notified_version_code"

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Papz Updates",
                    NotificationManager.IMPORTANCE_HIGH,
                ).apply {
                    description = "Alerts when a new Papz Beta version is ready to download and install"
                }
            )
        }
    }

    fun notifyUpdateAvailable(
        context: Context,
        versionName: String,
        versionCode: Int,
        predownloaded: Boolean = false,
        force: Boolean = false,
    ) {
        if (versionCode <= BuildConfig.VERSION_CODE) return

        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val lastCode = prefs.getInt(KEY_LAST_NOTIFIED_CODE, 0)
        if (!force && !predownloaded && lastCode >= versionCode) {
            return
        }
        prefs.edit().putInt(KEY_LAST_NOTIFIED_CODE, versionCode).apply()

        ensureChannel(context)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return

        val launchIntent = Intent(context, MainActivity::class.java).apply {
            action = ACTION_AUTO_UPDATE
            putExtra(EXTRA_AUTO_UPDATE, true)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val pendingIntent = PendingIntent.getActivity(context, NOTIFICATION_ID, launchIntent, flags)

        val title = if (predownloaded) {
            "Papz Beta v$versionName ready to install"
        } else {
            "Papz Beta v$versionName available"
        }
        val body = if (predownloaded) {
            "Verified on Wi-Fi · Tap to install now"
        } else {
            "Tap to download and install"
        }

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentTitle(title)
            .setContentText(body)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_RECOMMENDATION)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .addAction(0, if (predownloaded) "Install now" else "Download & Install", pendingIntent)
            .build()

        runCatching { nm.notify(NOTIFICATION_ID, notification) }
    }

    fun cancel(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        runCatching { nm.cancel(NOTIFICATION_ID) }
    }
}
