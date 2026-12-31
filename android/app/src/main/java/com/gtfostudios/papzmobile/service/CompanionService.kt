package com.gtfostudios.papzmobile.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.gtfostudios.papzmobile.MainActivity
import com.gtfostudios.papzmobile.R
import com.gtfostudios.papzmobile.net.CompanionServer
import com.gtfostudios.papzmobile.net.NsdBeacon
import com.gtfostudios.papzmobile.security.AppMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel

/**
 * Foreground Service keeping the Dev-Target LAN companion server (:8466) and NsdManager Wireless
 * ADB beacon alive with a persistent 1-tap [Pause]/[Resume] + [Disconnect] Kill Switch.
 * Refuses to stay running if the app is in Controller/Approver Mode.
 */
class CompanionService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var server: CompanionServer? = null
    private var nsdBeacon: NsdBeacon? = null

    override fun onCreate() {
        super.onCreate()
        CompanionState.init(this)
        createNotificationChannels()
        CompanionState.setNotificationRefreshHook { updateNotification() }
        CompanionState.setLeaseRequestAlertHook { req -> postLeaseAlertNotification(req) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_TOGGLE_PAUSE -> {
                val cur = CompanionState.snapshot()
                CompanionState.setPaused(!cur.paused)
                updateNotification()
                return START_STICKY
            }
            ACTION_STOP -> {
                stopCompanionAndSelf()
                return START_NOT_STICKY
            }
        }

        if (CompanionState.snapshot().appMode == AppMode.CONTROLLER) {
            stopCompanionAndSelf()
            return START_NOT_STICKY
        }

        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        if (server == null) {
            CompanionState.refreshWifiIp(this)
            CompanionState.setServiceError(null)
            val started = runCatching {
                CompanionServer(CompanionServer.DEFAULT_PORT, serviceScope).also { it.start() }
            }
            if (started.isFailure) {
                val msg = started.exceptionOrNull()?.message ?: "port ${CompanionServer.DEFAULT_PORT} busy"
                CompanionState.setServiceError(
                    "Could not bind :${CompanionServer.DEFAULT_PORT} ($msg). Stop any other Papz Mobile instance and tap Start Service."
                )
                stopCompanionAndSelf()
                return START_NOT_STICKY
            }
            server = started.getOrNull()
            nsdBeacon = NsdBeacon(this) { connectPort, pairPort ->
                CompanionState.updateAdbPorts(connectPort, pairPort)
            }.also {
                it.start("papz-${Build.MODEL.replace(" ", "-")}", CompanionServer.DEFAULT_PORT)
            }
            CompanionState.setRunning(true)
            updateNotification()
        }

        return START_STICKY
    }

    override fun onDestroy() {
        CompanionState.setNotificationRefreshHook(null)
        CompanionState.setLeaseRequestAlertHook(null)
        nsdBeacon?.stop()
        nsdBeacon = null
        server?.stop()
        server = null
        CompanionState.setRunning(false)
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun stopCompanionAndSelf() {
        nsdBeacon?.stop()
        nsdBeacon = null
        server?.stop()
        server = null
        CompanionState.setRunning(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun updateNotification() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        nm.notify(NOTIFICATION_ID, buildNotification())
    }

    private fun postLeaseAlertNotification(req: PendingLeaseRequest) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val openIntent = PendingIntent.getActivity(
            this,
            10,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notif = NotificationCompat.Builder(this, ALERT_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_vector)
            .setContentTitle("Approve AI Request (${req.scope}, ${req.ttlSecs / 60}m)?")
            .setContentText("${req.hostName}: ${req.reason}")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()
        nm.notify(ALERT_NOTIFICATION_ID, notif)
    }

    private fun buildNotification(): Notification {
        val st = CompanionState.snapshot()
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val pauseIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, CompanionService::class.java).setAction(ACTION_TOGGLE_PAUSE),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, CompanionService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val title = if (st.paused) {
            "Papz Mobile — PAUSED (Kill Switch Active)"
        } else {
            "Papz Mobile — Listening on ${st.wifiIp ?: "LAN"}:${CompanionServer.DEFAULT_PORT}"
        }
        val adbText = st.adbConnectPort?.let { "Wireless ADB :$it" } ?: "Wireless ADB: waiting"
        val leaseTag = if (st.requireLease) " · Lease Gate ON" else ""
        val body = "${st.pairedHosts.size} paired · $adbText$leaseTag"

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_vector)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(
                0,
                if (st.paused) "Resume" else "Pause",
                pauseIntent,
            )
            .addAction(0, "Disconnect", stopIntent)
            .build()
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Papz Mobile Companion",
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = "Persistent companion status and 1-tap Kill Switch controls"
                }
            )
            nm.createNotificationChannel(
                NotificationChannel(
                    ALERT_CHANNEL_ID,
                    "AI Lease Approval Requests",
                    NotificationManager.IMPORTANCE_HIGH,
                ).apply {
                    description = "Alerts when an AI agent requests a time-boxed Session Lease"
                }
            )
        }
    }

    companion object {
        private const val CHANNEL_ID = "papz_mobile_companion"
        private const val ALERT_CHANNEL_ID = "papz_mobile_lease_alerts"
        private const val NOTIFICATION_ID = 8466
        private const val ALERT_NOTIFICATION_ID = 8467
        const val ACTION_START = "com.gtfostudios.papzmobile.START"
        const val ACTION_TOGGLE_PAUSE = "com.gtfostudios.papzmobile.TOGGLE_PAUSE"
        const val ACTION_STOP = "com.gtfostudios.papzmobile.STOP"

        fun start(context: Context) {
            if (CompanionState.snapshot().appMode == AppMode.CONTROLLER) return
            val intent = Intent(context, CompanionService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            runCatching {
                context.startService(Intent(context, CompanionService::class.java).setAction(ACTION_STOP))
            }
        }
    }
}
