package com.gtfostudios.papzmobile.ui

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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.ui.zinc.ZincColors

/**
 * Root Mobile Dark Zinc router coordinating Controller Home / Device Detail,
 * Dev Target Companion, and the Standardized Settings overlay.
 */
@Composable
fun CompanionScreen(activity: FragmentActivity) {
    val context = LocalContext.current
    val ui by CompanionState.state.collectAsState()
    var showSettings by remember { mutableStateOf(false) }
    var confirmSwitchToDevTarget by remember { mutableStateOf(false) }

    Scaffold(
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
                    "Dev Target Mode opens the local pinned-TLS companion listener on port 8466 for dedicated lab phones. Leave Controller Mode active on everyday personal phones.",
                    color = ZincColors.TextSecondary,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmSwitchToDevTarget = false
                        showSettings = false
                        CompanionState.setAppMode(context, AppMode.DEV_TARGET)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = ZincColors.PrimaryBlue,
                        contentColor = ZincColors.OnPrimary,
                    ),
                ) {
                    Text("Switch to Dev Target")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmSwitchToDevTarget = false }) {
                    Text("Stay in Controller", color = ZincColors.TextMuted)
                }
            },
        )
    }
}
