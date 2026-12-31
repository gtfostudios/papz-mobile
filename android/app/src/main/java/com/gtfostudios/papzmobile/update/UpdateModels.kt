package com.gtfostudios.papzmobile.update

data class UpdateInfo(
    val versionCode: Int,
    val versionName: String,
    val apkUrl: String,
    val sha256: String,
    val sizeBytes: Long,
    val releaseNotes: String,
)

sealed interface UpdateStatus {
    data object Idle : UpdateStatus
    data object Checking : UpdateStatus
    data class UpToDate(val currentVersionName: String, val currentVersionCode: Int) : UpdateStatus
    data class Available(val info: UpdateInfo) : UpdateStatus
    data class Downloading(val info: UpdateInfo, val progressPct: Int, val bytesRead: Long, val totalBytes: Long) : UpdateStatus
    data class Verifying(val info: UpdateInfo) : UpdateStatus
    data class NeedsInstallPermission(val info: UpdateInfo, val apkPath: String) : UpdateStatus
    data class Installing(val info: UpdateInfo) : UpdateStatus
    data class Installed(val versionName: String) : UpdateStatus
    data class Error(val message: String) : UpdateStatus
}
