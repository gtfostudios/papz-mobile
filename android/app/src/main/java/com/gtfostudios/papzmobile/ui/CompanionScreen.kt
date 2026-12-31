package com.gtfostudios.papzmobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material.icons.outlined.SwapHoriz
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.service.CompanionState

/**
 * Root Jetpack Compose screen implementing the Stitch Option B (Security Console) header,
 * switching cleanly between Controller Mode and Dev Target Mode, with the compact flat
 * Beta Self-Updater footer (compiled out in the Play Store flavor).
 */
@Composable
fun CompanionScreen(activity: FragmentActivity) {
    val context = LocalContext.current
    val ui by CompanionState.state.collectAsState()
    var showPairSheet by remember { mutableStateOf(false) }
    var confirmSwitchToDevTarget by remember { mutableStateOf(false) }

    Scaffold(
        containerColor = PapzColors.SurfaceObsidian,
        contentWindowInsets = WindowInsets.safeDrawing,
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(PapzColors.SurfaceObsidian)
                .padding(padding),
        ) {
            // 1. Tactical Header Bar
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = if (ui.appMode == AppMode.CONTROLLER) {
                            Icons.Outlined.Terminal
                        } else {
                            Icons.Outlined.Smartphone
                        },
                        contentDescription = null,
                        tint = PapzColors.PrimaryCyan,
                        modifier = Modifier.size(22.dp),
                    )
                    Column {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = if (BuildConfig.UPDATER_ENABLED) "Papz Mobile Beta" else "Papz Mobile",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = PapzColors.TextPrimary,
                                maxLines = 1,
                            )
                            Text(
                                text = "v${BuildConfig.VERSION_NAME}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = PapzColors.TextMuted,
                                maxLines = 1,
                            )
                        }
                        if (ui.appMode == AppMode.CONTROLLER) {
                            Text(
                                text = "Controller · Inbound Server OFF",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Medium,
                                color = PapzColors.SuccessEmerald,
                                maxLines = 1,
                            )
                        } else {
                            Text(
                                text = "Dev Target Mode",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Medium,
                                color = PapzColors.PrimaryCyan,
                                maxLines = 1,
                            )
                        }
                    }
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (ui.appMode == AppMode.CONTROLLER) {
                        Surface(
                            onClick = { showPairSheet = true },
                            shape = RoundedCornerShape(999.dp),
                            color = PapzColors.SurfaceHigh,
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.QrCode2,
                                    contentDescription = "Pair Dev Target",
                                    tint = PapzColors.TextPrimary,
                                    modifier = Modifier.size(16.dp),
                                )
                                Text(
                                    text = "Pair",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = PapzColors.TextPrimary,
                                    maxLines = 1,
                                    softWrap = false,
                                )
                            }
                        }
                    }

                    // Mode Switch Button (Controller <-> Dev Target)
                    Surface(
                        onClick = {
                            if (ui.appMode == AppMode.CONTROLLER) {
                                // Guard against accidentally starting :8466 on a personal phone.
                                confirmSwitchToDevTarget = true
                            } else {
                                CompanionState.setAppMode(context, AppMode.CONTROLLER)
                            }
                        },
                        shape = CircleShape,
                        color = PapzColors.SurfaceHigh,
                        modifier = Modifier.size(38.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.SwapHoriz,
                                contentDescription = if (ui.appMode == AppMode.CONTROLLER) {
                                    "Switch to Dev Target"
                                } else {
                                    "Switch to Controller"
                                },
                                tint = PapzColors.TextPrimary,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                }
            }

            HorizontalDivider(color = PapzColors.Hairline, thickness = 1.dp)

            // 2. Scrollable Primary Console Surface
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                if (ui.appMode == AppMode.CONTROLLER) {
                    ControllerConsole(
                        activity = activity,
                        ui = ui,
                        showPairSheet = showPairSheet,
                        onDismissPairSheet = { showPairSheet = false },
                        onOpenPairSheet = { showPairSheet = true },
                    )
                } else {
                    DevTargetConsole(activity = activity, ui = ui)
                }

                // 3. Compact Beta Self-Updater Footer (Beta flavor only)
                if (BuildConfig.UPDATER_ENABLED) {
                    HorizontalDivider(color = PapzColors.Hairline, thickness = 1.dp)
                    BetaUpdaterSection(ui = ui)
                }
            }
        }
    }

    if (confirmSwitchToDevTarget) {
        AlertDialog(
            onDismissRequest = { confirmSwitchToDevTarget = false },
            containerColor = PapzColors.SurfaceLow,
            title = { Text("Switch to Dev Target Mode?", color = PapzColors.TextPrimary) },
            text = {
                Text(
                    "Dev Target Mode opens the local pinned-TLS companion listener on port 8466 for dedicated lab phones. Leave Controller Mode active on everyday personal phones.",
                    color = PapzColors.TextMuted,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmSwitchToDevTarget = false
                        CompanionState.setAppMode(context, AppMode.DEV_TARGET)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = PapzColors.PrimaryCyan,
                        contentColor = PapzColors.OnPrimaryDark,
                    ),
                ) {
                    Text("Switch to Dev Target")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmSwitchToDevTarget = false }) {
                    Text("Stay in Controller", color = PapzColors.TextMuted)
                }
            },
        )
    }
}
