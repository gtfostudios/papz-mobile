package com.gtfostudios.papzmobile.ui

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.service.CompanionUiState
import com.gtfostudios.papzmobile.update.AppUpdater
import com.gtfostudios.papzmobile.update.UpdateStatus
import kotlinx.coroutines.launch

/**
 * Compact flat hairline Beta Self-Updater footer matching Stitch Option B (Security Console).
 * Rendered only when BuildConfig.UPDATER_ENABLED && AppUpdater.isSupported (compiled out of `play`).
 */
@Composable
fun BetaUpdaterSection(ui: CompanionUiState, modifier: Modifier = Modifier) {
    if (!BuildConfig.UPDATER_ENABLED || !AppUpdater.isSupported) return

    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val status by AppUpdater.status.collectAsState()
    var showFeedEditor by remember { mutableStateOf(false) }
    var feedInput by remember(ui.customUpdateFeedUrl) { mutableStateOf(ui.customUpdateFeedUrl) }
    val activeFeed = AppUpdater.effectiveFeedUrl(ui.customUpdateFeedUrl)

    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Beta Self-Updater",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = PapzColors.TextPrimary,
                    maxLines = 1,
                )
                val subText = when (val st = status) {
                    is UpdateStatus.Idle -> "v${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE}) · SHA-256 verified"
                    is UpdateStatus.Checking -> "Checking feed..."
                    is UpdateStatus.UpToDate -> "v${st.currentVersionName} · Up to date"
                    is UpdateStatus.Available -> "Update available: v${st.info.versionName} (#${st.info.versionCode})"
                    is UpdateStatus.Downloading -> {
                        val kbRead = st.bytesRead / 1024L
                        val kbTotal = st.totalBytes / 1024L
                        if (kbTotal > 0L) "Downloading ${st.progressPct}% ($kbRead / $kbTotal KB)" else "Downloading $kbRead KB"
                    }
                    is UpdateStatus.Verifying -> "Verifying SHA-256..."
                    is UpdateStatus.NeedsInstallPermission -> "Enable 'Allow from this source' to resume"
                    is UpdateStatus.Installing -> "Launching Android installer..."
                    is UpdateStatus.Installed -> "Installed v${st.versionName}"
                    is UpdateStatus.Error -> st.message
                }
                val subColor = when (status) {
                    is UpdateStatus.UpToDate, is UpdateStatus.Installed -> PapzColors.SuccessEmerald
                    is UpdateStatus.Available, is UpdateStatus.NeedsInstallPermission -> PapzColors.PrimaryCyan
                    is UpdateStatus.Error -> PapzColors.DangerSoft
                    else -> PapzColors.TextMuted
                }
                Text(
                    text = subText,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = subColor,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            Spacer(Modifier.width(8.dp))

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                IconButton(
                    onClick = { showFeedEditor = !showFeedEditor },
                    modifier = Modifier.size(38.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Tune,
                        contentDescription = "Feed URL",
                        tint = if (showFeedEditor) PapzColors.PrimaryCyan else PapzColors.TextMuted,
                        modifier = Modifier.size(18.dp),
                    )
                }

                val busy = status is UpdateStatus.Checking ||
                    status is UpdateStatus.Downloading ||
                    status is UpdateStatus.Verifying ||
                    status is UpdateStatus.Installing

                if (status is UpdateStatus.Available) {
                    val info = (status as UpdateStatus.Available).info
                    Button(
                        onClick = { scope.launch { AppUpdater.downloadAndInstall(context, info) } },
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = PapzColors.PrimaryCyan,
                            contentColor = PapzColors.OnPrimaryDark,
                        ),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Install", maxLines = 1, softWrap = false, fontWeight = FontWeight.SemiBold)
                    }
                } else {
                    OutlinedButton(
                        enabled = !busy,
                        onClick = { scope.launch { AppUpdater.checkForUpdate(ui.customUpdateFeedUrl) } },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = PapzColors.SurfaceHigh,
                            contentColor = PapzColors.PrimaryCyan,
                        ),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                    ) {
                        Text(
                            text = if (busy) "Checking..." else "Check for Updates",
                            maxLines = 1,
                            softWrap = false,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }

        when (val st = status) {
            is UpdateStatus.Checking, is UpdateStatus.Verifying, is UpdateStatus.Installing -> {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth().height(3.dp),
                    color = PapzColors.PrimaryCyan,
                    trackColor = PapzColors.SurfaceHigh,
                )
            }
            is UpdateStatus.Downloading -> {
                if (st.totalBytes > 0L) {
                    LinearProgressIndicator(
                        progress = { st.progressPct / 100f },
                        modifier = Modifier.fillMaxWidth().height(3.dp),
                        color = PapzColors.PrimaryCyan,
                        trackColor = PapzColors.SurfaceHigh,
                    )
                } else {
                    LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth().height(3.dp),
                        color = PapzColors.PrimaryCyan,
                        trackColor = PapzColors.SurfaceHigh,
                    )
                }
            }
            is UpdateStatus.Available -> {
                if (st.info.releaseNotes.isNotBlank()) {
                    Text(
                        text = st.info.releaseNotes,
                        style = MaterialTheme.typography.bodySmall,
                        color = PapzColors.TextPrimary,
                    )
                }
                Text(
                    text = "SHA-256: ${st.info.sha256.take(24)}...",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = PapzColors.TextMuted,
                )
            }
            else -> {}
        }

        if (showFeedEditor) {
            HorizontalDivider(color = PapzColors.Hairline, thickness = 1.dp)
            Text(
                text = "Active feed: $activeFeed",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = PapzColors.TextMuted,
            )
            OutlinedTextField(
                value = feedInput,
                onValueChange = { feedInput = it },
                label = { Text("Custom Feed URL (optional)") },
                placeholder = { Text("http://<lan-ip>:8468/version.json") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        CompanionState.setCustomUpdateFeedUrl(feedInput)
                        AppUpdater.resetStatus()
                        Toast.makeText(context, "Saved update feed", Toast.LENGTH_SHORT).show()
                    },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = PapzColors.PrimaryCyan,
                        contentColor = PapzColors.OnPrimaryDark,
                    ),
                ) {
                    Text("Save Feed", maxLines = 1, softWrap = false)
                }
                OutlinedButton(
                    onClick = {
                        feedInput = ""
                        CompanionState.setCustomUpdateFeedUrl("")
                        AppUpdater.resetStatus()
                        Toast.makeText(context, "Reset to GitHub Releases", Toast.LENGTH_SHORT).show()
                    },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, PapzColors.OutlineStrong),
                ) {
                    Text("Reset Default", maxLines = 1, softWrap = false, color = PapzColors.TextPrimary)
                }
            }
        }
    }
}
