package com.gtfostudios.papzmobile

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color as AndroidColor
import android.os.Build
import android.os.Bundle
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.MaterialTheme
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.service.CompanionService
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.ui.CompanionScreen
import com.gtfostudios.papzmobile.ui.PairDeepLink
import com.gtfostudios.papzmobile.ui.zinc.ZincDarkColorScheme
import com.gtfostudios.papzmobile.update.AppUpdater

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
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(AndroidColor.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(AndroidColor.TRANSPARENT),
        )
        CompanionState.init(this)
        AppUpdater.pruneCachedApks(this)
        handleIncomingPairIntent(intent)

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

        setContent {
            MaterialTheme(colorScheme = ZincDarkColorScheme) {
                CompanionScreen(activity = this)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingPairIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        CompanionState.refreshWifiIp(this)
        AppUpdater.resumePendingInstall(this)
    }

    private fun handleIncomingPairIntent(incoming: Intent?) {
        val parsed = PairDeepLink.parse(incoming?.dataString) ?: return
        // Scanning a Dev Target QR code switches straight into Controller Mode and pre-fills the TLS pin.
        CompanionState.setAppMode(this, AppMode.CONTROLLER)
        CompanionState.setPendingPairLink(parsed)
    }
}
