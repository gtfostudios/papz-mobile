package com.gtfostudios.papzmobile.ui

import android.os.Build
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.DeveloperMode
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.service.CompanionUiState
import com.gtfostudios.papzmobile.ui.zinc.ZincCircleIconButton
import com.gtfostudios.papzmobile.ui.zinc.ZincColors
import com.gtfostudios.papzmobile.ui.zinc.ZincGroupedCard
import com.gtfostudios.papzmobile.ui.zinc.ZincInsetDivider
import com.gtfostudios.papzmobile.ui.zinc.ZincRow
import com.gtfostudios.papzmobile.ui.zinc.ZincSectionHeader
import com.gtfostudios.papzmobile.ui.zinc.ZincToggleRow
import com.gtfostudios.papzmobile.update.AppUpdater
import com.gtfostudios.papzmobile.update.UpdateStatus
import kotlinx.coroutines.launch

/**
 * Standardized Mobile Dark Zinc Settings screen (Screen 4 template).
 * Reusable structure across apps: centered Settings + circular Close button,
 * grouped Security & Mode card, and grouped Updates & diagnostics card.
 */
@Composable
fun SettingsScreen(
    ui: CompanionUiState,
    onClose: () -> Unit,
    onRequestSwitchToDevTarget: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val updateStatus by AppUpdater.status.collectAsState()
    var showFeedDialog by remember { mutableStateOf(false) }
    var showLicensesDialog by remember { mutableStateOf(false) }
    var feedDraft by remember(ui.customUpdateFeedUrl) { mutableStateOf(ui.customUpdateFeedUrl) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ZincColors.Canvas)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        // Centered Settings title + circular Close button
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp),
        ) {
            Text(
                text = "Settings",
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold,
                color = ZincColors.TextPrimary,
                modifier = Modifier.align(Alignment.Center),
            )
            ZincCircleIconButton(
                icon = Icons.Outlined.Close,
                contentDescription = "Close settings",
                onClick = onClose,
                modifier = Modifier
                    .align(Alignment.CenterEnd)
                    .testTag("btn_settings_close"),
            )
        }

        // 1. Security & Mode Group
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ZincSectionHeader(title = "Security & Mode")
            ZincGroupedCard {
                if (ui.appMode == AppMode.DEV_TARGET) {
                    ZincToggleRow(
                        title = "Require signed lease",
                        description = "Ask for an Approver-signed biometric lease before AI agents can control this dev phone.",
                        checked = ui.requireLease,
                        onCheckedChange = { CompanionState.setRequireLease(it) },
                        switchTestTag = "toggle_require_lease",
                    )
                    ZincInsetDivider()
                } else {
                    ZincRow(
                        title = "Biometric approver key",
                        subtitle = if (ui.biometricBound) {
                            "Hardware-backed AndroidKeyStore ECDSA P-256"
                        } else {
                            "Set a screen lock to enable hardware biometric signing"
                        },
                        leadingDotColor = if (ui.biometricBound) ZincColors.SuccessEmerald else ZincColors.TextMuted,
                        trailingText = ui.approverId.take(12).ifEmpty { "-" },
                        trailingMonospace = true,
                    )
                    ZincInsetDivider()
                }

                ZincRow(
                    title = "Operating mode",
                    leadingIcon = Icons.Outlined.PhoneAndroid,
                    trailingText = if (ui.appMode == AppMode.CONTROLLER) "Controller" else "Dev Target",
                    showChevron = true,
                    modifier = Modifier.testTag("row_operating_mode"),
                    onClick = {
                        if (ui.appMode == AppMode.CONTROLLER) {
                            onRequestSwitchToDevTarget()
                        } else {
                            CompanionState.setAppMode(context, AppMode.CONTROLLER)
                            onClose()
                        }
                    },
                )
            }
        }

        // 2. Updates & Diagnostics Group
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ZincSectionHeader(title = "Updates & diagnostics")
            ZincGroupedCard {
                ZincRow(
                    title = "Version",
                    leadingIcon = Icons.Outlined.Info,
                    trailingText = "${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE})",
                    trailingTabular = true,
                    modifier = Modifier.testTag("row_version"),
                )

                ZincInsetDivider()
                ZincRow(
                    title = "Native Rust engine",
                    subtitle = if (ui.rustEngineLoaded) {
                        "16 KB JNI active · CIDR & pairing verified in Rust"
                    } else {
                        ui.rustEngineError ?: "Running pure-Kotlin fallback"
                    },
                    leadingDotColor = if (ui.rustEngineLoaded) ZincColors.SuccessEmerald else ZincColors.TextMuted,
                    trailingText = ui.rustEngineInfo,
                    trailingMonospace = true,
                    modifier = Modifier.testTag("row_rust_engine"),
                    onClick = { CompanionState.probeRustEngine() },
                )

                if (BuildConfig.UPDATER_ENABLED && AppUpdater.isSupported) {
                    ZincInsetDivider()
                    val (updateTrailing, updateColor) = when (val st = updateStatus) {
                        is UpdateStatus.Idle -> "Check" to ZincColors.TextMuted
                        is UpdateStatus.Checking -> "Checking..." to ZincColors.AccentBlue
                        is UpdateStatus.UpToDate -> "Up to date" to ZincColors.SuccessEmerald
                        is UpdateStatus.Available -> "Install v${st.info.versionName}" to ZincColors.AccentBlue
                        is UpdateStatus.Downloading -> "${st.progressPct}%" to ZincColors.AccentBlue
                        is UpdateStatus.Verifying -> "Verifying..." to ZincColors.AccentBlue
                        is UpdateStatus.NeedsInstallPermission -> "Allow installs" to ZincColors.AccentBlue
                        is UpdateStatus.Installing -> "Installing..." to ZincColors.AccentBlue
                        is UpdateStatus.Installed -> "Installed" to ZincColors.SuccessEmerald
                        is UpdateStatus.Error -> "Error" to ZincColors.DestructiveText
                    }
                    val updateSubtitle = when (val st = updateStatus) {
                        is UpdateStatus.Available -> st.info.releaseNotes.ifBlank { "SHA-256 ${st.info.sha256.take(16)}..." }
                        is UpdateStatus.Error -> st.message
                        is UpdateStatus.NeedsInstallPermission -> "Enable 'Allow from this source' — install resumes automatically."
                        else -> null
                    }
                    ZincRow(
                        title = if (updateStatus is UpdateStatus.Available) {
                            "Update available"
                        } else {
                            "Check for updates"
                        },
                        subtitle = updateSubtitle,
                        leadingIcon = Icons.Outlined.Refresh,
                        leadingIconTint = if (updateStatus is UpdateStatus.Available) ZincColors.AccentBlue else ZincColors.TextSecondary,
                        trailingText = updateTrailing,
                        trailingTextColor = updateColor,
                        trailingTabular = true,
                        showChevron = true,
                        modifier = Modifier.testTag("row_check_updates"),
                        onClick = {
                            when (val st = updateStatus) {
                                is UpdateStatus.Available -> scope.launch { AppUpdater.downloadAndInstall(context, st.info) }
                                is UpdateStatus.Downloading, is UpdateStatus.Verifying, is UpdateStatus.Installing -> {}
                                else -> scope.launch { AppUpdater.checkForUpdate(ui.customUpdateFeedUrl) }
                            }
                        },
                    )
                    if (updateStatus is UpdateStatus.Checking ||
                        updateStatus is UpdateStatus.Downloading ||
                        updateStatus is UpdateStatus.Verifying ||
                        updateStatus is UpdateStatus.Installing
                    ) {
                        val st = updateStatus
                        if (st is UpdateStatus.Downloading && st.totalBytes > 0L) {
                            LinearProgressIndicator(
                                progress = { st.progressPct / 100f },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp)
                                    .padding(bottom = 12.dp)
                                    .height(3.dp),
                                color = ZincColors.AccentBlue,
                                trackColor = ZincColors.Control,
                            )
                        } else {
                            LinearProgressIndicator(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp)
                                    .padding(bottom = 12.dp)
                                    .height(3.dp),
                                color = ZincColors.AccentBlue,
                                trackColor = ZincColors.Control,
                            )
                        }
                    }

                    ZincInsetDivider()
                    val feedLabel = if (ui.customUpdateFeedUrl.isBlank()) "GitHub Releases" else "Custom LAN"
                    ZincRow(
                        title = "Custom update feed",
                        leadingIcon = Icons.Outlined.Tune,
                        trailingText = feedLabel,
                        showChevron = true,
                        modifier = Modifier.testTag("row_update_feed"),
                        onClick = {
                            feedDraft = ui.customUpdateFeedUrl
                            showFeedDialog = true
                        },
                    )

                    ZincInsetDivider()
                    ZincToggleRow(
                        title = "Notify about updates",
                        description = if (BuildConfig.FCM_CONFIGURED) {
                            "Instant push alerts + background check. Tap a notification to download and install."
                        } else {
                            "Periodic background check. Tap a notification to download and install."
                        },
                        checked = ui.notifyUpdates,
                        onCheckedChange = { CompanionState.setNotifyUpdates(context, it) },
                        switchTestTag = "toggle_notify_updates",
                    )

                    ZincInsetDivider()
                    ZincToggleRow(
                        title = "Pre-download on Wi-Fi",
                        description = "Verify SHA-256 on unmetered Wi-Fi so tapping the notification installs immediately.",
                        checked = ui.wifiPreDownloadUpdates,
                        onCheckedChange = { CompanionState.setWifiPreDownloadUpdates(it) },
                        switchTestTag = "toggle_wifi_predownload",
                    )
                }

                ZincInsetDivider()
                ZincRow(
                    title = "Developer options",
                    leadingIcon = Icons.Outlined.DeveloperMode,
                    showChevron = true,
                    modifier = Modifier.testTag("row_developer_options"),
                    onClick = { openDeveloperOptions(context) },
                )

                ZincInsetDivider()
                ZincRow(
                    title = "Copy debug info",
                    leadingIcon = Icons.Outlined.ContentCopy,
                    modifier = Modifier.testTag("row_copy_debug_info"),
                    onClick = {
                        val info = buildString {
                            appendLine("app=Papz${if (BuildConfig.UPDATER_ENABLED) " Beta" else ""}")
                            appendLine("version=${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE})")
                            appendLine("mode=${ui.appMode.wire}")
                            appendLine("local_test=${ui.localTestActive}")
                            appendLine("fcm_configured=${BuildConfig.FCM_CONFIGURED}")
                            appendLine("rust_jni_loaded=${ui.rustEngineLoaded}")
                            appendLine("rust_engine=${ui.rustEngineInfo}")
                            appendLine("android=API ${Build.VERSION.SDK_INT} (${Build.MODEL})")
                            appendLine("device_id=${ui.deviceId}")
                            appendLine("approver_id=${ui.approverId}")
                            appendLine("biometric_bound=${ui.biometricBound}")
                            appendLine("managed_targets=${ui.managedTargets.size}")
                        }
                        copyToClipboard(context, info, "debug info")
                    },
                )

                ZincInsetDivider()
                ZincRow(
                    title = "Open source licenses",
                    leadingIcon = Icons.Outlined.Description,
                    showChevron = true,
                    modifier = Modifier.testTag("row_licenses"),
                    onClick = { showLicensesDialog = true },
                )
            }
        }
    }

    if (showFeedDialog) {
        AlertDialog(
            onDismissRequest = { showFeedDialog = false },
            containerColor = ZincColors.Card,
            title = { Text("Custom Update Feed", color = ZincColors.TextPrimary) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Leave blank to use universal GitHub Releases, or enter a local `papz-mobile serve-apk` URL.",
                        style = MaterialTheme.typography.bodySmall,
                        color = ZincColors.TextMuted,
                    )
                    OutlinedTextField(
                        value = feedDraft,
                        onValueChange = { feedDraft = it },
                        label = { Text("version.json URL") },
                        placeholder = { Text("http://<lan-ip>:8468/version.json") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        CompanionState.setCustomUpdateFeedUrl(feedDraft)
                        AppUpdater.resetStatus()
                        showFeedDialog = false
                        Toast.makeText(context, "Saved update feed", Toast.LENGTH_SHORT).show()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = ZincColors.PrimaryBlue,
                        contentColor = ZincColors.OnPrimary,
                    ),
                ) {
                    Text("Save")
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = {
                            feedDraft = ""
                            CompanionState.setCustomUpdateFeedUrl("")
                            AppUpdater.resetStatus()
                            showFeedDialog = false
                            Toast.makeText(context, "Reset to GitHub Releases", Toast.LENGTH_SHORT).show()
                        },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, ZincColors.BorderCard),
                    ) {
                        Text("Reset", color = ZincColors.TextPrimary)
                    }
                    TextButton(onClick = { showFeedDialog = false }) {
                        Text("Cancel", color = ZincColors.TextMuted)
                    }
                }
            },
        )
    }

    if (showLicensesDialog) {
        AlertDialog(
            onDismissRequest = { showLicensesDialog = false },
            containerColor = ZincColors.Card,
            title = { Text("Open Source Licenses", color = ZincColors.TextPrimary) },
            text = {
                Text(
                    text = "Papz is dual-licensed under MIT OR Apache-2.0.\n\nIncluded open-source Android libraries & fonts:\n• AndroidX Jetpack Compose & Material 3 (Apache-2.0)\n• AndroidX Biometric, Fragment & WorkManager (Apache-2.0)\n• Kotlinx Coroutines (Apache-2.0)\n• ZXing Core QR Encoder (Apache-2.0)\n• Google Sans Flex & Google Sans Code (SIL OFL-1.1)",
                    style = MaterialTheme.typography.bodySmall,
                    color = ZincColors.TextSecondary,
                )
            },
            confirmButton = {
                TextButton(onClick = { showLicensesDialog = false }) {
                    Text("Close", color = ZincColors.AccentBlue)
                }
            },
        )
    }
}
