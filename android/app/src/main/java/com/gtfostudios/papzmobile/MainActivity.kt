package com.gtfostudios.papzmobile

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.graphics.Color
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.service.CompanionService
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.ui.CompanionScreen

class MainActivity : FragmentActivity() {
    private val requestNotifPermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { _ ->
        if (CompanionState.snapshot().appMode == AppMode.DEV_TARGET) {
            CompanionService.start(this)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CompanionState.init(this)

        if (CompanionState.snapshot().appMode == AppMode.DEV_TARGET) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                requestNotifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                CompanionService.start(this)
            }
        }

        val scheme = darkColorScheme(
            primary = Color(0xFF38BDF8),
            secondary = Color(0xFF22C55E),
            background = Color(0xFF0B1120),
            surface = Color(0xFF111827),
            surfaceVariant = Color(0xFF1E293B),
        )

        setContent {
            MaterialTheme(colorScheme = scheme) {
                CompanionScreen(activity = this)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        CompanionState.refreshWifiIp(this)
    }
}
