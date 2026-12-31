package com.gtfostudios.papzmobile.update

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.gtfostudios.papzmobile.service.CompanionState
import java.util.concurrent.TimeUnit

/**
 * Beta-only WorkManager OTA checker & optional Wi-Fi pre-downloader.
 * Serves both as the zero-Firebase periodic fallback for open-source builds and as the
 * pinned-manifest verification worker triggered by FCM `type=app_update` data pushes.
 */
class UpdateCheckWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        CompanionState.init(applicationContext)
        val st = CompanionState.snapshot()
        if (!st.notifyUpdates) return Result.success()

        val forceNotify = inputData.getBoolean(KEY_FORCE_NOTIFY, false)
        val info = AppUpdater.checkForUpdate(st.customUpdateFeedUrl).getOrNull() ?: return Result.success()

        val predownloaded = if (st.wifiPreDownloadUpdates && isUnmeteredNetwork(applicationContext)) {
            AppUpdater.preDownloadOnly(applicationContext, info)
        } else {
            false
        }

        UpdateNotifier.notifyUpdateAvailable(
            context = applicationContext,
            versionName = info.versionName,
            versionCode = info.versionCode,
            predownloaded = predownloaded,
            force = forceNotify,
        )
        return Result.success()
    }

    private fun isUnmeteredNetwork(context: Context): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
        val active = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(active) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
    }

    companion object {
        private const val PERIODIC_WORK_NAME = "papz_beta_ota_periodic_check"
        private const val IMMEDIATE_WORK_NAME = "papz_beta_ota_push_check"
        private const val KEY_FORCE_NOTIFY = "force_notify"

        fun schedulePeriodic(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val req = PeriodicWorkRequestBuilder<UpdateCheckWorker>(6, TimeUnit.HOURS)
                .setConstraints(constraints)
                .build()
            runCatching {
                WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
                    PERIODIC_WORK_NAME,
                    ExistingPeriodicWorkPolicy.KEEP,
                    req,
                )
            }
        }

        fun cancelPeriodic(context: Context) {
            runCatching {
                WorkManager.getInstance(context.applicationContext).cancelUniqueWork(PERIODIC_WORK_NAME)
            }
        }

        fun enqueueImmediateCheck(context: Context, forceNotify: Boolean = true) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val req = OneTimeWorkRequestBuilder<UpdateCheckWorker>()
                .setConstraints(constraints)
                .setInputData(workDataOf(KEY_FORCE_NOTIFY to forceNotify))
                .build()
            runCatching {
                WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
                    IMMEDIATE_WORK_NAME,
                    ExistingWorkPolicy.REPLACE,
                    req,
                )
            }
        }
    }
}
