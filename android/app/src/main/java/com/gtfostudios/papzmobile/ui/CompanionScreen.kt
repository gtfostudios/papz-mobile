package com.gtfostudios.papzmobile.ui

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.security.ApproverCrypto
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.ui.zinc.ZincColors
import com.gtfostudios.papzmobile.update.AppUpdater

/**
 * Root Mobile Dark Zinc router coordinating Controller Home / Device Detail,
 * Dev Target Companion, and the Standardized Settings overlay.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun CompanionScreen(activity: FragmentActivity) {
    val context = LocalContext.current
    val ui by CompanionState.state.collectAsState()
    var showSettings by remember { mutableStateOf(false) }
    var confirmSwitchToDevTarget by remember { mutableStateOf(false) }

    // Tapping a Beta update notification opens Settings and auto-downloads + verifies + installs.
    LaunchedEffect(ui.autoUpdateRequested) {
        if (ui.autoUpdateRequested && CompanionState.consumeAutoUpdateRequest()) {
            if (BuildConfig.UPDATER_ENABLED && AppUpdater.isSupported) {
                showSettings = true
                AppUpdater.autoCheckAndInstall(context, ui.customUpdateFeedUrl)
            }
        }
    }

    Scaffold(
        modifier = Modifier
            .semantics { testTagsAsResourceId = true }
            .testTag("papz_root"),
        containerColor = ZincColors.Canvas,
        contentWindowInsets = WindowInsets.safeDrawing,
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(ZincColors.Canvas)
                .padding(padding),
        ) {
            if (showSettings) {
                SettingsScreen(
                    ui = ui,
                    onClose = { showSettings = false },
                    onRequestSwitchToDevTarget = { confirmSwitchToDevTarget = true },
                )
            } else if (ui.appMode == AppMode.CONTROLLER) {
                ControllerConsole(
                    activity = activity,
                    ui = ui,
                    onOpenSettings = { showSettings = true },
                )
            } else {
                DevTargetConsole(
                    activity = activity,
                    ui = ui,
                    onOpenSettings = { showSettings = true },
                )
            }
        }
    }

    if (confirmSwitchToDevTarget) {
        AlertDialog(
            onDismissRequest = { confirmSwitchToDevTarget = false },
            containerColor = ZincColors.Card,
            title = { Text("Switch to Dev Target Mode?", color = ZincColors.TextPrimary) },
            text = {
                Text(
                    "Dedicated Dev Target Mode keeps port 8466 open for lab phones. On a personal phone, use 'Test on this phone' in Controller Mode instead so access stays time-limited and self-signed.",
                    color = ZincColors.TextSecondary,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmSwitchToDevTarget = false
                        // Risk-tiered biometric gate: switching a Controller phone into permanent Dev Target Mode lowers security posture.
                        ApproverCrypto.confirmActionWithBiometric(
                            activity = activity,
                            title = "Switch to Dev Target Mode",
                            subtitle = "Confirm opening persistent companion listener on this phone",
                            onConfirmed = {
                                showSettings = false
                                CompanionState.setAppMode(context, AppMode.DEV_TARGET)
                            },
                            onError = { msg -> Toast.makeText(activity, msg, Toast.LENGTH_SHORT).show() },
                        )
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = ZincColors.PrimaryBlue,
                        contentColor = ZincColors.OnPrimary,
                    ),
                    modifier = Modifier.testTag("btn_confirm_switch_dev_target"),
                ) {
                    Text("Switch to Dev Target")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { confirmSwitchToDevTarget = false },
                    modifier = Modifier.testTag("btn_cancel_switch_dev_target"),
                ) {
                    Text("Stay in Controller", color = ZincColors.TextMuted)
                }
            },
        )
    }
}
