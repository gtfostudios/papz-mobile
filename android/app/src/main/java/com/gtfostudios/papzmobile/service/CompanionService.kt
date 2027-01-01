package com.gtfostudios.papzmobile.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import com.gtfostudios.papzmobile.MainActivity
import com.gtfostudios.papzmobile.R
import com.gtfostudios.papzmobile.net.CompanionServer
import com.gtfostudios.papzmobile.net.NsdBeacon
import com.gtfostudios.papzmobile.security.AppMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Foreground Service keeping the LAN companion server (:8466) and NsdManager Wireless ADB beacon
 * alive with a persistent 1-tap Kill Switch notification.
 * Runs in Dev Target Mode, or in Controller Mode strictly while an opt-in, time-bounded
 * self-signed Local Test session is active (auto-stops when the lease expires).
 */
class CompanionService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lockGuard = Any()
    private var server: CompanionServer? = null
    private var nsdBeacon: NsdBeacon? = null
    private var localTestTimerJob: Job? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    override fun onCreate() {
        super.onCreate()
        CompanionState.init(this)
        createNotificationChannels()
        CompanionState.setNotificationRefreshHook {
            syncPowerLocks()
            updateNotification()
        }
        CompanionState.setLeaseRequestAlertHook { req -> postLeaseAlertNotification(req) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_TOGGLE_PAUSE -> {
                val cur = CompanionState.snapshot()
                CompanionState.setPaused(!cur.paused)
                syncPowerLocks()
                updateNotification()
                return START_STICKY
            }
            ACTION_STOP -> {
                if (CompanionState.snapshot().localTestActive) {
                    CompanionState.stopLocalTest(this)
                }
                stopCompanionAndSelf()
                return START_NOT_STICKY
            }
        }

        val stNow = CompanionState.snapshot()
        if (stNow.appMode == AppMode.CONTROLLER && !stNow.localTestActive) {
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
                CompanionServer(
                    CompanionServer.DEFAULT_PORT,
                    serviceScope,
                    applicationContext,
                ).also { it.start() }
            }
            if (started.isFailure) {
                val msg = started.exceptionOrNull()?.message ?: "port ${CompanionServer.DEFAULT_PORT} busy"
                CompanionState.setServiceError(
                    "Could not bind :${CompanionServer.DEFAULT_PORT} ($msg). Stop any other Papz instance and tap Start Service."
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
            syncPowerLocks()
            updateNotification()
        } else {
            syncPowerLocks()
        }

        // Enforce auto-expiry timer whenever running as an opt-in Controller Local Test session.
        if (CompanionState.snapshot().appMode == AppMode.CONTROLLER && CompanionState.snapshot().localTestActive) {
            startLocalTestExpiryWatcher()
        } else {
            localTestTimerJob?.cancel()
            localTestTimerJob = null
        }

        return START_STICKY
    }

    private fun startLocalTestExpiryWatcher() {
        localTestTimerJob?.cancel()
        localTestTimerJob = serviceScope.launch {
            while (isActive) {
                val st = CompanionState.snapshot()
                if (!st.localTestActive || st.appMode != AppMode.CONTROLLER) break
                val now = System.currentTimeMillis() / 1000L
                if (now >= st.localTestExpiresAtUnix) {
                    CompanionState.stopLocalTest(this@CompanionService)
                    stopCompanionAndSelf()
                    break
                }
                updateNotification()
                delay(15_000L)
            }
        }
    }

    override fun onDestroy() {
        localTestTimerJob?.cancel()
        localTestTimerJob = null
        CompanionState.setNotificationRefreshHook(null)
        CompanionState.setLeaseRequestAlertHook(null)
        releasePowerLocks()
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
        localTestTimerJob?.cancel()
        localTestTimerJob = null
        releasePowerLocks()
        nsdBeacon?.stop()
        nsdBeacon = null
        server?.stop()
        server = null
        CompanionState.setRunning(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /**
     * Holds PARTIAL_WAKE_LOCK + WIFI_MODE_FULL_LOW_LATENCY strictly while Dev Target Mode's
     * :8466 listener is active and unpaused so screen-off OLED sleep never drops LAN ARP/TCP.
     * Released immediately on Pause (Kill Switch), Controller Mode, or service stop.
     */
    @Suppress("DEPRECATION")
    private fun syncPowerLocks() {
        synchronized(lockGuard) {
            val st = CompanionState.snapshot()
            val shouldHold = server != null && st.appMode == AppMode.DEV_TARGET && !st.paused
            if (!shouldHold) {
                releasePowerLocksLocked()
                return
            }

            if (wakeLock == null) {
                val pm = applicationContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
                wakeLock = pm?.newWakeLock(
                    PowerManager.PARTIAL_WAKE_LOCK,
                    "papz-mobile:companion-listener",
                )?.apply {
                    setReferenceCounted(false)
                }
            }
            if (wakeLock?.isHeld == false) {
                runCatching { wakeLock?.acquire() }
            }

            if (wifiLock == null) {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                wifiLock = wm?.createWifiLock(mode, "papz-mobile:companion-wifi")?.apply {
                    setReferenceCounted(false)
                }
            }
            if (wifiLock?.isHeld == false) {
                runCatching { wifiLock?.acquire() }
            }
        }
    }

    private fun releasePowerLocks() {
        synchronized(lockGuard) {
            releasePowerLocksLocked()
        }
    }

    private fun releasePowerLocksLocked() {
        runCatching {
            if (wifiLock?.isHeld == true) wifiLock?.release()
        }
        wifiLock = null
        runCatching {
            if (wakeLock?.isHeld == true) wakeLock?.release()
        }
        wakeLock = null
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
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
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

        val isLocalTest = st.appMode == AppMode.CONTROLLER && st.localTestActive
        val remMins = ((st.localTestExpiresAtUnix - (System.currentTimeMillis() / 1000L)).coerceAtLeast(0L) + 59L) / 60L
        val title = when {
            isLocalTest -> "Papz — Local Test Active (${remMins}m left)"
            st.paused -> "Papz — PAUSED (Kill Switch Active)"
            else -> "Papz — Listening on ${st.wifiIp ?: "LAN"}:${CompanionServer.DEFAULT_PORT}"
        }
        val adbText = st.adbConnectPort?.let { "Wireless ADB :$it" } ?: "Wireless ADB: waiting"
        val leaseTag = when {
            isLocalTest && st.localTestScopePackage.isNotBlank() -> " · Fence: ${st.localTestScopePackage}"
            isLocalTest -> " · Self-signed lease"
            st.requireLease -> " · Lease Gate ON"
            else -> ""
        }
        val body = "${st.pairedHosts.size} paired · $adbText$leaseTag"

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)

        if (isLocalTest) {
            builder.addAction(0, "Stop Test", stopIntent)
        } else {
            builder
                .addAction(0, if (st.paused) "Resume" else "Pause", pauseIntent)
                .addAction(0, "Disconnect", stopIntent)
        }
        return builder.build()
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Papz Companion",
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
            val st = CompanionState.snapshot()
            if (st.appMode == AppMode.CONTROLLER && !st.localTestActive) return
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
