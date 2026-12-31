package com.gtfostudios.papzmobile.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.gtfostudios.papzmobile.BuildConfig
import com.gtfostudios.papzmobile.net.CompanionServer
import com.gtfostudios.papzmobile.net.ControllerClient
import com.gtfostudios.papzmobile.net.RemoteTargetOverview
import com.gtfostudios.papzmobile.security.AppMode
import com.gtfostudios.papzmobile.security.ApproverCrypto
import com.gtfostudios.papzmobile.security.Ipv4Cidr
import com.gtfostudios.papzmobile.security.ManagedTargetRecord
import com.gtfostudios.papzmobile.service.ActiveLeaseRecord
import com.gtfostudios.papzmobile.service.CompanionService
import com.gtfostudios.papzmobile.service.CompanionState
import com.gtfostudios.papzmobile.service.CompanionUiState
import com.gtfostudios.papzmobile.service.PendingLeaseRequest
import com.gtfostudios.papzmobile.update.AppUpdater
import com.gtfostudios.papzmobile.update.UpdateStatus
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CompanionScreen(activity: FragmentActivity) {
    val context = LocalContext.current
    val ui by CompanionState.state.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        val appTitle = if (BuildConfig.UPDATER_ENABLED) "Papz Mobile Beta" else "Papz Mobile"
                        Text(appTitle, fontWeight = FontWeight.Bold)
                        val roleLabel = if (ui.appMode == AppMode.CONTROLLER) {
                            "Controller / Approver Mode"
                        } else {
                            "Dev Target Companion"
                        }
                        Text(
                            "v${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE}) · $roleLabel",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                ),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // 0. Dual-Mode Switcher: Dev Target (:8466 ON) vs Controller/Approver (:8466 OFF)
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = ui.appMode == AppMode.DEV_TARGET,
                    onClick = { CompanionState.setAppMode(context, AppMode.DEV_TARGET) },
                    shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                ) {
                    Text("Dev Target")
                }
                SegmentedButton(
                    selected = ui.appMode == AppMode.CONTROLLER,
                    onClick = { CompanionState.setAppMode(context, AppMode.CONTROLLER) },
                    shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                ) {
                    Text("Controller")
                }
            }

            if (ui.appMode == AppMode.CONTROLLER) {
                ControllerModeContent(activity = activity, ui = ui)
            } else {
                DevTargetModeContent(activity = activity, ui = ui)
            }

            if (BuildConfig.UPDATER_ENABLED && AppUpdater.isSupported) {
                BetaUpdateCard(ui = ui)
            }
        }
    }
}

@Composable
private fun BetaUpdateCard(ui: CompanionUiState) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val status by AppUpdater.status.collectAsState()
    var showFeedEditor by remember { mutableStateOf(false) }
    var feedInput by remember(ui.customUpdateFeedUrl) { mutableStateOf(ui.customUpdateFeedUrl) }
    val activeFeed = AppUpdater.effectiveFeedUrl(ui.customUpdateFeedUrl)

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = when (status) {
                is UpdateStatus.Available -> Color(0xFF172554)
                is UpdateStatus.Error -> Color(0xFF451A1A)
                else -> MaterialTheme.colorScheme.surfaceVariant
            },
        ),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        "Beta Self-Updater",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        "Installed: v${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE})",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                TextButton(onClick = { showFeedEditor = !showFeedEditor }) {
                    Text(if (showFeedEditor) "Hide Feed" else "Feed URL")
                }
            }

            when (val st = status) {
                is UpdateStatus.Idle -> {
                    Text(
                        "Checks GitHub Releases (or a custom LAN `papz-mobile serve-apk` URL) with mandatory SHA-256 verification.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                is UpdateStatus.Checking -> {
                    Text("Checking $activeFeed ...", style = MaterialTheme.typography.bodySmall)
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                is UpdateStatus.UpToDate -> {
                    Text(
                        "Up to date (v${st.currentVersionName} #${st.currentVersionCode}).",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFF4ADE80),
                    )
                }
                is UpdateStatus.Available -> {
                    Text(
                        "Update available: v${st.info.versionName} (#${st.info.versionCode})",
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFF93C5FD),
                    )
                    if (st.info.releaseNotes.isNotBlank()) {
                        Text(st.info.releaseNotes, style = MaterialTheme.typography.bodySmall)
                    }
                    Text(
                        "SHA-256: ${st.info.sha256.take(16)}...",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                    )
                    Button(
                        onClick = { scope.launch { AppUpdater.downloadAndInstall(context, st.info) } },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Download & Install v${st.info.versionName}")
                    }
                }
                is UpdateStatus.Downloading -> {
                    val kbRead = st.bytesRead / 1024L
                    val kbTotal = st.totalBytes / 1024L
                    val label = if (kbTotal > 0L) "${st.progressPct}% ($kbRead / $kbTotal KB)" else "$kbRead KB"
                    Text("Downloading v${st.info.versionName}: $label", style = MaterialTheme.typography.bodySmall)
                    if (st.totalBytes > 0L) {
                        LinearProgressIndicator(
                            progress = { st.progressPct / 100f },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                }
                is UpdateStatus.Verifying -> {
                    Text("Verifying SHA-256 digest...", style = MaterialTheme.typography.bodySmall)
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                is UpdateStatus.NeedsInstallPermission -> {
                    Text(
                        "Enable 'Allow from this source' in Android Settings — install will resume automatically when you return.",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFFDE047),
                    )
                }
                is UpdateStatus.Installing -> {
                    Text("Handing verified APK to Android installer...", style = MaterialTheme.typography.bodySmall)
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                is UpdateStatus.Installed -> {
                    Text(
                        "Installed v${st.versionName} successfully.",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFF4ADE80),
                    )
                }
                is UpdateStatus.Error -> {
                    Text(st.message, style = MaterialTheme.typography.bodySmall, color = Color(0xFFFCA5A5))
                }
            }

            if (status !is UpdateStatus.Downloading && status !is UpdateStatus.Verifying && status !is UpdateStatus.Installing) {
                OutlinedButton(
                    onClick = { scope.launch { AppUpdater.checkForUpdate(ui.customUpdateFeedUrl) } },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Check for Updates")
                }
            }

            if (showFeedEditor) {
                HorizontalDivider()
                Text(
                    "Active feed: $activeFeed",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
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
                    FilledTonalButton(onClick = {
                        CompanionState.setCustomUpdateFeedUrl(feedInput)
                        AppUpdater.resetStatus()
                        Toast.makeText(context, "Saved update feed", Toast.LENGTH_SHORT).show()
                    }) {
                        Text("Save Feed")
                    }
                    OutlinedButton(onClick = {
                        feedInput = ""
                        CompanionState.setCustomUpdateFeedUrl("")
                        AppUpdater.resetStatus()
                        Toast.makeText(context, "Reset to GitHub Releases", Toast.LENGTH_SHORT).show()
                    }) {
                        Text("Reset Default")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DevTargetModeContent(activity: FragmentActivity, ui: CompanionUiState) {
    val context = LocalContext.current
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var cidrInput by remember { mutableStateOf("") }
    var cidrError by remember { mutableStateOf<String?>(null) }
    var pendingPublicCidr by remember { mutableStateOf<String?>(null) }
    var webhookInput by remember(ui.webhookUrl) { mutableStateOf(ui.webhookUrl) }

    LaunchedEffect(ui.pairingExpiresAtMs, ui.pendingRequests.size, ui.activeLeases.size) {
        while (
            (ui.pairingCode != null && System.currentTimeMillis() < ui.pairingExpiresAtMs) ||
            ui.pendingRequests.any { it.status == "pending" } ||
            ui.activeLeases.isNotEmpty()
        ) {
            nowMs = System.currentTimeMillis()
            delay(1000)
        }
        nowMs = System.currentTimeMillis()
    }

    val nowUnix = nowMs / 1000L
    val openRequests = ui.pendingRequests.filter { it.status == "pending" && it.expiresAtUnix > nowUnix }
    val validLeases = ui.activeLeases.filter { it.expiresAtUnix > nowUnix }

    // 1. Live Status & Kill Switch Card
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = when {
                ui.paused -> Color(0xFF451A1A)
                ui.running -> Color(0xFF0E2936)
                else -> MaterialTheme.colorScheme.surfaceVariant
            },
        ),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            val statusHeadline = when {
                !ui.running -> "Companion Stopped"
                ui.paused -> "PAUSED — Kill Switch Active"
                else -> "Listening on ${ui.wifiIp ?: "Wi-Fi"}:${CompanionServer.DEFAULT_PORT}"
            }
            Text(
                statusHeadline,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = when {
                    ui.paused -> Color(0xFFFCA5A5)
                    ui.running -> Color(0xFF38BDF8)
                    else -> MaterialTheme.colorScheme.onSurface
                },
            )
            val fpShort = ui.tlsFingerprint.take(12).ifEmpty { "-" }
            Text(
                "ID: ${ui.deviceId} · TLS: $fpShort · ADB: ${ui.adbConnectPort?.toString() ?: "waiting"}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
            ui.serviceError?.let { err ->
                Text(
                    err,
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFFFCA5A5),
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = {
                        if (ui.running) {
                            CompanionService.stop(context)
                        } else {
                            CompanionService.start(context)
                        }
                    },
                    modifier = Modifier.weight(1f),
                ) {
                    Text(if (ui.running) "Stop Service" else "Start Service")
                }
                Button(
                    onClick = { CompanionState.setPaused(!ui.paused) },
                    enabled = ui.running,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (ui.paused) Color(0xFF16A34A) else Color(0xFFDC2626),
                        contentColor = Color.White,
                    ),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(if (ui.paused) "Resume AI" else "Kill Switch")
                }
            }
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Require Signed Lease", fontWeight = FontWeight.Medium)
                    Text(
                        if (ui.requireLease) {
                            "Active leases: ${validLeases.size} · ADB port hidden until approved"
                        } else {
                            "Optional · Active leases: ${validLeases.size}"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = ui.requireLease,
                    onCheckedChange = { CompanionState.setRequireLease(it) },
                )
            }
            if (validLeases.isNotEmpty()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val top = validLeases.last()
                    val minsLeft = ((top.expiresAtUnix - nowUnix) / 60L).coerceAtLeast(0L)
                    Text(
                        "Lease ${top.leaseId} (${top.scope}, ${top.authLevel}, ${minsLeft}m left)",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = Color(0xFF86EFAC),
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { CompanionState.clearActiveLeases() }) {
                        Text("Revoke", color = Color(0xFFF87171))
                    }
                }
            }
        }
    }

    // 2. Pending AI Lease Requests Card (On-Device Approval)
    if (openRequests.isNotEmpty()) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF2B2110)),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "Pending AI Access Requests (${openRequests.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFFFDE047),
                )
                for (req in openRequests) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            "${req.hostName} (${req.peerIp}) → ${req.scope.uppercase()} (${req.ttlSecs / 60}m)",
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            "Reason: ${req.reason}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        if (req.allowedPackages.isNotEmpty()) {
                            Text(
                                "Packages: ${req.allowedPackages.joinToString(", ")}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = {
                                    approveLeaseOnDevice(activity, ui.deviceId, req, req.ttlSecs)
                                },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = Color(0xFF16A34A),
                                    contentColor = Color.White,
                                ),
                            ) {
                                Text("Approve ${req.ttlSecs / 60}m")
                            }
                            OutlinedButton(onClick = { CompanionState.denyLeaseRequest(req.requestId) }) {
                                Text("Deny", color = Color(0xFFF87171))
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Host -> Phone 6-Digit Pairing Card
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                "Pair Computer or Controller Phone",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                "Works natively across macOS, Linux, Windows, WSL2, or a second phone in Controller Mode.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            val active = ui.isPairingActive(nowMs)
            if (active && ui.pairingCode != null) {
                val secsLeft = ((ui.pairingExpiresAtMs - nowMs) / 1000L).coerceAtLeast(0L)
                val spaced = ui.pairingCode.chunked(3).joinToString(" ")
                val hostAddr = ui.wifiIp ?: "<phone-ip>"
                val cliCmd = "papz-mobile pair-app ${ui.pairingCode} --host $hostAddr"
                val pairUri = ui.wifiIp?.let { ip ->
                    PairDeepLink(
                        hostIp = ip,
                        port = CompanionServer.DEFAULT_PORT,
                        code = ui.pairingCode,
                        fpPrefix = ui.tlsFingerprint.take(16),
                    ).toUriString()
                }
                val qrBitmap = remember(pairUri) { pairUri?.let { QrCodeRenderer.render(it, 440) } }

                Text(
                    spaced,
                    fontSize = 36.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFF38BDF8),
                )
                Text(
                    "Expires in ${secsLeft}s · One-time code · TLS pin ${ui.tlsFingerprint.take(12).ifEmpty { "-" }}",
                    style = MaterialTheme.typography.labelMedium,
                )
                if (qrBitmap != null) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(Color.White)
                                .padding(10.dp),
                        ) {
                            Image(
                                bitmap = qrBitmap,
                                contentDescription = "TLS-pinned pairing QR code",
                                modifier = Modifier.size(180.dp),
                            )
                        }
                    }
                    Text(
                        "Point your personal phone's Camera at this QR to open Controller Mode with pre-verified TLS pin.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(
                    cliCmd,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    FilledTonalButton(onClick = { copyToClipboard(context, cliCmd, "CLI command") }) {
                        Text("Copy CLI")
                    }
                    if (pairUri != null) {
                        FilledTonalButton(onClick = { copyToClipboard(context, pairUri, "pairing link") }) {
                            Text("Copy Pair Link")
                        }
                    }
                    OutlinedButton(onClick = { CompanionState.cancelPairingWindow() }) {
                        Text("Cancel")
                    }
                }
            } else {
                Button(
                    onClick = {
                        if (!ui.running) CompanionService.start(context)
                        CompanionState.openPairingWindow(120L)
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Generate 6-Digit Pairing Code")
                }
            }
        }
    }

    // 4. Allowed IPs / CIDRs Socket Firewall Card
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                "Allowed IPs / CIDRs (Pre-Handshake Lock)",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                "Only IPs matching this allowlist can reach port ${CompanionServer.DEFAULT_PORT}. Everything else is dropped before TLS.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                for (cidr in ui.allowedCidrs) {
                    AssistChip(
                        onClick = {
                            if (cidr != "127.0.0.1/32") {
                                CompanionState.removeAllowedCidr(cidr)
                            }
                        },
                        label = { Text(if (cidr == "127.0.0.1/32") "$cidr (USB)" else "$cidr ✕") },
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = cidrInput,
                    onValueChange = {
                        cidrInput = it
                        cidrError = null
                    },
                    label = { Text("IP or CIDR") },
                    placeholder = { Text("192.168.1.0/24") },
                    singleLine = true,
                    isError = cidrError != null,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                Button(onClick = {
                    val parsed = Ipv4Cidr.parse(cidrInput)
                    if (parsed == null) {
                        cidrError = "Invalid IPv4 or CIDR"
                    } else if (!parsed.isPrivateOrLocal()) {
                        pendingPublicCidr = parsed.canonical
                    } else {
                        CompanionState.addAllowedCidr(parsed.canonical)
                        cidrInput = ""
                    }
                }) {
                    Text("Add")
                }
            }
            cidrError?.let {
                Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ui.wifiIp?.let { ip ->
                    Ipv4Cidr.subnet24ForIp(ip)?.let { lan ->
                        OutlinedButton(onClick = { CompanionState.addAllowedCidr(lan) }) {
                            Text("Allow $lan")
                        }
                    }
                }
                ui.lastSeenPeerIp?.takeIf { it != "127.0.0.1" }?.let { peer ->
                    OutlinedButton(onClick = { CompanionState.lockToOnlyIp(peer) }) {
                        Text("Lock to $peer")
                    }
                }
            }
            if (ui.blockedIps.isNotEmpty()) {
                Text(
                    "Recently blocked peers (tap to allow /32):",
                    style = MaterialTheme.typography.labelMedium,
                    color = Color(0xFFFCA5A5),
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (ip in ui.blockedIps) {
                        AssistChip(
                            onClick = { CompanionState.addAllowedCidr("$ip/32") },
                            label = { Text("+ Allow $ip") },
                        )
                    }
                }
            }
        }
    }

    // 5. Paired Computers, Trusted Approvers & Optional ntfy Webhook
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                "Paired Computers (${ui.pairedHosts.size}) & Approvers (${ui.trustedApprovers.size})",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            if (ui.pairedHosts.isEmpty()) {
                Text(
                    "No paired computers yet. Generate a 6-digit code above to pair.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                for (h in ui.pairedHosts) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(h.hostName, fontWeight = FontWeight.Medium)
                            Text(
                                "${h.peerIp} · ${h.hostId}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        TextButton(onClick = { CompanionState.revokeHost(h.hostId) }) {
                            Text("Revoke", color = Color(0xFFF87171))
                        }
                    }
                }
            }
            if (ui.trustedApprovers.isNotEmpty()) {
                HorizontalDivider()
                for (a in ui.trustedApprovers) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(a.approverName, fontWeight = FontWeight.Medium)
                            Text(
                                "Approver · ${a.approverId}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = Color(0xFF86EFAC),
                            )
                        }
                        if (a.approverId != ui.approverId) {
                            TextButton(onClick = { CompanionState.revokeApprover(a.approverId) }) {
                                Text("Revoke", color = Color(0xFFF87171))
                            }
                        }
                    }
                }
            }
            HorizontalDivider()
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = webhookInput,
                    onValueChange = { webhookInput = it },
                    label = { Text("Alert Webhook (optional)") },
                    placeholder = { Text("https://ntfy.sh/my-topic") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                FilledTonalButton(onClick = {
                    CompanionState.setWebhookUrl(webhookInput)
                    Toast.makeText(context, "Saved webhook", Toast.LENGTH_SHORT).show()
                }) {
                    Text("Save")
                }
            }
            Spacer(Modifier.height(2.dp))
            OutlinedButton(
                onClick = { openDeveloperOptions(context) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Open Android Developer Options / Wireless Debugging")
            }
        }
    }

    pendingPublicCidr?.let { cidr ->
        AlertDialog(
            onDismissRequest = { pendingPublicCidr = null },
            title = { Text("Warning: Public IP Range", color = Color(0xFFEF4444)) },
            text = {
                Text(
                    "$cidr is NOT a private local network (RFC1918) range. Allowing public IPs can expose your dev phone outside your LAN. Are you sure you want to add it?"
                )
            },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626)),
                    onClick = {
                        CompanionState.addAllowedCidr(cidr)
                        cidrInput = ""
                        pendingPublicCidr = null
                    },
                ) {
                    Text("Allow Anyway")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingPublicCidr = null }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ControllerModeContent(activity: FragmentActivity, ui: CompanionUiState) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var targetIp by remember { mutableStateOf("") }
    var targetPort by remember { mutableIntStateOf(CompanionServer.DEFAULT_PORT) }
    var pairCode by remember { mutableStateOf("") }
    var expectedFpPrefix by remember { mutableStateOf("") }
    var pairStatus by remember { mutableStateOf<String?>(null) }
    var pairingBusy by remember { mutableStateOf(false) }

    val overviews = remember { mutableStateMapOf<String, RemoteTargetOverview>() }
    val errors = remember { mutableStateMapOf<String, String>() }
    val remoteCidrInputs = remember { mutableStateMapOf<String, String>() }

    LaunchedEffect(ui.pendingPairLink) {
        val link = CompanionState.consumePendingPairLink()
        if (link != null) {
            targetIp = link.hostIp
            targetPort = link.port
            pairCode = link.code
            expectedFpPrefix = link.fpPrefix
            pairStatus = "Loaded QR pairing link for ${link.hostIp}:${link.port}"
        }
    }

    suspend fun refreshAllTargets() {
        for (t in ui.managedTargets) {
            ControllerClient.fetchOverview(t)
                .onSuccess { ov ->
                    overviews[t.deviceId] = ov
                    errors.remove(t.deviceId)
                }
                .onFailure { err ->
                    errors[t.deviceId] = err.message ?: "unreachable"
                }
        }
    }

    LaunchedEffect(ui.managedTargets) {
        while (true) {
            if (ui.managedTargets.isNotEmpty()) {
                refreshAllTargets()
            }
            delay(3500)
        }
    }

    // 1. Personal Phone Safety Shield Card
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF0E2E22)),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                "Inbound Server OFF — Safe for Personal Phone",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = Color(0xFF4ADE80),
            )
            Text(
                "Port 8466 is closed. This phone only sends outbound pinned-TLS approvals and Kill Switch commands to your paired Dev Targets.",
                style = MaterialTheme.typography.bodySmall,
            )
            val keyBadge = if (ui.biometricBound) "Hardware Biometric ECDSA P-256" else "Dev Unlocked ECDSA P-256 (set screen lock for biometrics)"
            Text(
                "Approver: ${ui.approverId.ifEmpty { "-" }} · $keyBadge",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = Color(0xFF86EFAC),
            )
        }
    }

    // 2. Pair a Dev Target Phone Card
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                "Pair a Dev Target Phone",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                "Scan the Dev Target QR code with your camera, paste a pairing link, or enter its LAN IP and 6-digit code below.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedTextField(
                value = targetIp,
                onValueChange = {
                    targetIp = it
                    expectedFpPrefix = ""
                },
                label = { Text("Dev Phone IP") },
                placeholder = { Text("192.168.1.50") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = pairCode,
                onValueChange = { pairCode = it.filter { ch -> ch.isDigit() }.take(6) },
                label = { Text("6-Digit Code") },
                placeholder = { Text("123456") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            if (expectedFpPrefix.isNotBlank()) {
                Text(
                    "QR TLS Pin Lock: $expectedFpPrefix...",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = Color(0xFF4ADE80),
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    enabled = !pairingBusy && targetIp.isNotBlank() && pairCode.length == 6,
                    onClick = {
                        pairingBusy = true
                        pairStatus = null
                        scope.launch {
                            val identity = ApproverCrypto.loadOrCreateIdentity(context)
                            val name = "${Build.MODEL} (Controller)"
                            ControllerClient.pairAsApprover(
                                hostIp = targetIp.trim(),
                                port = targetPort,
                                code = pairCode.trim(),
                                approverId = identity.approverId,
                                approverName = name,
                                pubkeySpkiB64 = identity.pubkeySpkiB64,
                                expectedCertSha256Prefix = expectedFpPrefix.ifBlank { null },
                            ).onSuccess { rec ->
                                CompanionState.upsertManagedTarget(rec)
                                pairCode = ""
                                expectedFpPrefix = ""
                                targetPort = CompanionServer.DEFAULT_PORT
                                pairStatus = "Paired with ${rec.deviceName} (TLS pin ${rec.pinnedCertSha256.take(12)})"
                                refreshAllTargets()
                            }.onFailure { err ->
                                pairStatus = "Pairing failed: ${err.message}"
                            }
                            pairingBusy = false
                        }
                    },
                    modifier = Modifier.weight(1f),
                ) {
                    Text(if (pairingBusy) "Pairing..." else "Pair Dev Target")
                }
                OutlinedButton(
                    onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()
                        val parsed = PairDeepLink.parse(clip)
                        if (parsed != null) {
                            targetIp = parsed.hostIp
                            targetPort = parsed.port
                            pairCode = parsed.code
                            expectedFpPrefix = parsed.fpPrefix
                            pairStatus = "Pasted QR link for ${parsed.hostIp}:${parsed.port}"
                        } else {
                            pairStatus = "Clipboard does not contain a papz-mobile://pair link"
                        }
                    },
                ) {
                    Text("Paste Link")
                }
            }
            pairStatus?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = Color(0xFF38BDF8))
            }
        }
    }

    // 3. Managed Dev Target Cards
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Managed Dev Phones (${ui.managedTargets.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                if (ui.managedTargets.isNotEmpty()) {
                    TextButton(onClick = { scope.launch { refreshAllTargets() } }) {
                        Text("Refresh")
                    }
                }
            }

            if (ui.managedTargets.isEmpty()) {
                Text(
                    "No Dev Target phones paired yet.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                for (target in ui.managedTargets) {
                    val ov = overviews[target.deviceId]
                    val err = errors[target.deviceId]
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(ov?.deviceName ?: target.deviceName, fontWeight = FontWeight.Bold)
                                    Text(
                                        "${target.hostIp}:${target.port} · pin ${target.pinnedCertSha256.take(10)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                TextButton(onClick = { CompanionState.removeManagedTarget(target.deviceId) }) {
                                    Text("Remove", color = Color(0xFFF87171))
                                }
                            }

                            if (err != null) {
                                Text("Offline: $err", color = Color(0xFFFCA5A5), style = MaterialTheme.typography.bodySmall)
                            } else if (ov != null) {
                                Text(
                                    "Status: ${if (ov.paused) "PAUSED" else "ACTIVE"} · ADB: ${ov.adbConnectPort ?: "-"} · Lease Gate: ${if (ov.requireLease) "ON" else "OFF"}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (ov.paused) Color(0xFFFCA5A5) else Color(0xFF38BDF8),
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(
                                        onClick = {
                                            sendRemoteAdminWithApproval(
                                                activity = activity,
                                                target = target,
                                                action = if (ov.paused) "resume" else "pause",
                                                arg = "",
                                                onDone = { scope.launch { refreshAllTargets() } },
                                            )
                                        },
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = if (ov.paused) Color(0xFF16A34A) else Color(0xFFDC2626),
                                            contentColor = Color.White,
                                        ),
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Text(if (ov.paused) "Resume" else "Kill Switch")
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            sendRemoteAdminWithApproval(
                                                activity = activity,
                                                target = target,
                                                action = "set_require_lease",
                                                arg = (!ov.requireLease).toString(),
                                                onDone = { scope.launch { refreshAllTargets() } },
                                            )
                                        },
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Text(if (ov.requireLease) "Unlock Gate" else "Require Lease")
                                    }
                                }

                                // Remote Firewall CIDRs (signed ECDSA P-256 add_cidr / remove_cidr)
                                HorizontalDivider()
                                Text(
                                    "Remote Firewall CIDRs (${ov.allowedCidrs.size})",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    for (cidr in ov.allowedCidrs) {
                                        AssistChip(
                                            onClick = {
                                                if (cidr != "127.0.0.1/32") {
                                                    sendRemoteAdminWithApproval(
                                                        activity = activity,
                                                        target = target,
                                                        action = "remove_cidr",
                                                        arg = cidr,
                                                        onDone = { scope.launch { refreshAllTargets() } },
                                                    )
                                                }
                                            },
                                            label = { Text(if (cidr == "127.0.0.1/32") "$cidr (USB)" else "$cidr ✕") },
                                        )
                                    }
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    val cidrDraft = remoteCidrInputs[target.deviceId].orEmpty()
                                    OutlinedTextField(
                                        value = cidrDraft,
                                        onValueChange = { remoteCidrInputs[target.deviceId] = it },
                                        label = { Text("Add CIDR") },
                                        placeholder = { Text("192.168.1.0/24") },
                                        singleLine = true,
                                        modifier = Modifier.weight(1f),
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    FilledTonalButton(
                                        enabled = cidrDraft.isNotBlank(),
                                        onClick = {
                                            val parsed = Ipv4Cidr.parse(cidrDraft)
                                            if (parsed == null) {
                                                Toast.makeText(context, "Invalid IPv4/CIDR", Toast.LENGTH_SHORT).show()
                                            } else {
                                                sendRemoteAdminWithApproval(
                                                    activity = activity,
                                                    target = target,
                                                    action = "add_cidr",
                                                    arg = parsed.canonical,
                                                    onDone = {
                                                        remoteCidrInputs[target.deviceId] = ""
                                                        scope.launch { refreshAllTargets() }
                                                    },
                                                )
                                            }
                                        },
                                    ) {
                                        Text("Add")
                                    }
                                }

                                // Remote Paired Hosts (signed revoke_host)
                                if (ov.pairedHosts.isNotEmpty()) {
                                    HorizontalDivider()
                                    Text(
                                        "Paired Hosts (${ov.pairedHosts.size})",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    for (h in ov.pairedHosts) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(h.hostName, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                                                Text(
                                                    "${h.peerIp} · ${h.hostId}",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontFamily = FontFamily.Monospace,
                                                )
                                            }
                                            TextButton(
                                                onClick = {
                                                    sendRemoteAdminWithApproval(
                                                        activity = activity,
                                                        target = target,
                                                        action = "revoke_host",
                                                        arg = h.hostId,
                                                        onDone = { scope.launch { refreshAllTargets() } },
                                                    )
                                                },
                                            ) {
                                                Text("Revoke", color = Color(0xFFF87171))
                                            }
                                        }
                                    }
                                }

                                for (req in ov.pendingRequests) {
                                    HorizontalDivider()
                                    Text(
                                        "Request: ${req.hostName} → ${req.scope.uppercase()} (${req.ttlSecs / 60}m)",
                                        fontWeight = FontWeight.SemiBold,
                                        color = Color(0xFFFDE047),
                                    )
                                    Text(req.reason, style = MaterialTheme.typography.bodySmall)
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(
                                            onClick = {
                                                approveRemoteLeaseWithBiometric(
                                                    activity = activity,
                                                    target = target,
                                                    req = req,
                                                    ttlSecs = req.ttlSecs,
                                                    onDone = { scope.launch { refreshAllTargets() } },
                                                )
                                            },
                                            colors = ButtonDefaults.buttonColors(
                                                containerColor = Color(0xFF16A34A),
                                                contentColor = Color.White,
                                            ),
                                        ) {
                                            Text("Approve ${req.ttlSecs / 60}m")
                                        }
                                        OutlinedButton(
                                            onClick = {
                                                sendRemoteAdminWithApproval(
                                                    activity = activity,
                                                    target = target,
                                                    action = "deny_request",
                                                    arg = req.requestId,
                                                    onDone = { scope.launch { refreshAllTargets() } },
                                                )
                                            },
                                        ) {
                                            Text("Deny", color = Color(0xFFF87171))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun approveLeaseOnDevice(
    activity: FragmentActivity,
    targetDeviceId: String,
    req: PendingLeaseRequest,
    ttlSecs: Long,
) {
    val identity = ApproverCrypto.loadOrCreateIdentity(activity)
    val now = System.currentTimeMillis() / 1000L
    val leaseId = "ls-" + ApproverCrypto.randomHex(6)
    val nonce = ApproverCrypto.randomHex(8)
    val expiresAt = now + ttlSecs.coerceIn(60L, 28_800L)
    val canonical = ApproverCrypto.canonicalLeaseString(
        leaseId = leaseId,
        approverId = identity.approverId,
        targetDeviceId = targetDeviceId,
        hostId = "*",
        scope = req.scope,
        allowedPackages = req.allowedPackages,
        authLevel = identity.authLevel,
        issuedAt = now,
        expiresAt = expiresAt,
        nonce = nonce,
    )
    ApproverCrypto.signWithApproval(
        activity = activity,
        title = "Approve AI Session Lease",
        subtitle = "${req.hostName} · ${req.scope} · ${ttlSecs / 60}m",
        payload = canonical.toByteArray(Charsets.UTF_8),
        onSigned = { sigB64, _, id ->
            val claimsJson = JSONObject().apply {
                put("lease_id", leaseId)
                put("approver_id", id.approverId)
                put("target_device_id", targetDeviceId)
                put("host_id", "*")
                put("scope", req.scope)
                put("allowed_packages", JSONArray(req.allowedPackages))
                put("auth_level", id.authLevel)
                put("issued_at", now)
                put("expires_at", expiresAt)
                put("nonce", nonce)
            }
            val signedLease = JSONObject().apply {
                put("claims", claimsJson)
                put("signature_b64", sigB64)
            }
            val approverJson = JSONObject().apply {
                put("approver_id", id.approverId)
                put("approver_name", "${Build.MODEL} (On-Device)")
                put("pubkey_spki_b64", id.pubkeySpkiB64)
                put("added_at_unix", now)
            }
            CompanionState.recordApprovedLease(
                requestId = req.requestId,
                leaseRecord = ActiveLeaseRecord(
                    leaseId = leaseId,
                    approverId = id.approverId,
                    scope = req.scope,
                    authLevel = id.authLevel,
                    expiresAtUnix = expiresAt,
                    allowedPackages = req.allowedPackages,
                ),
                signedLeaseJson = signedLease.toString(),
                approverJson = approverJson.toString(),
            )
            Toast.makeText(activity, "Approved lease $leaseId (${ttlSecs / 60}m)", Toast.LENGTH_SHORT).show()
        },
        onError = { msg ->
            Toast.makeText(activity, msg, Toast.LENGTH_LONG).show()
        },
    )
}

private fun approveRemoteLeaseWithBiometric(
    activity: FragmentActivity,
    target: ManagedTargetRecord,
    req: PendingLeaseRequest,
    ttlSecs: Long,
    onDone: () -> Unit,
) {
    val identity = ApproverCrypto.loadOrCreateIdentity(activity)
    val now = System.currentTimeMillis() / 1000L
    val leaseId = "ls-" + ApproverCrypto.randomHex(6)
    val nonce = ApproverCrypto.randomHex(8)
    val expiresAt = now + ttlSecs.coerceIn(60L, 28_800L)
    val canonical = ApproverCrypto.canonicalLeaseString(
        leaseId = leaseId,
        approverId = identity.approverId,
        targetDeviceId = target.deviceId,
        hostId = "*",
        scope = req.scope,
        allowedPackages = req.allowedPackages,
        authLevel = identity.authLevel,
        issuedAt = now,
        expiresAt = expiresAt,
        nonce = nonce,
    )
    ApproverCrypto.signWithApproval(
        activity = activity,
        title = "Approve AI Access on ${target.deviceName}",
        subtitle = "${req.hostName} · ${req.scope} · ${ttlSecs / 60}m",
        payload = canonical.toByteArray(Charsets.UTF_8),
        onSigned = { sigB64, _, id ->
            val claimsJson = JSONObject().apply {
                put("lease_id", leaseId)
                put("approver_id", id.approverId)
                put("target_device_id", target.deviceId)
                put("host_id", "*")
                put("scope", req.scope)
                put("allowed_packages", JSONArray(req.allowedPackages))
                put("auth_level", id.authLevel)
                put("issued_at", now)
                put("expires_at", expiresAt)
                put("nonce", nonce)
            }
            val signedLease = JSONObject().apply {
                put("claims", claimsJson)
                put("signature_b64", sigB64)
            }
            val approverJson = JSONObject().apply {
                put("approver_id", id.approverId)
                put("approver_name", "${Build.MODEL} (Controller)")
                put("pubkey_spki_b64", id.pubkeySpkiB64)
                put("added_at_unix", now)
            }
            kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Main).launch {
                ControllerClient.submitApprovedLease(target, req.requestId, signedLease, approverJson)
                    .onSuccess {
                        Toast.makeText(activity, "Approved ${req.scope} on ${target.deviceName}", Toast.LENGTH_SHORT).show()
                        onDone()
                    }
                    .onFailure { err ->
                        Toast.makeText(activity, "Approval send failed: ${err.message}", Toast.LENGTH_LONG).show()
                    }
            }
        },
        onError = { msg -> Toast.makeText(activity, msg, Toast.LENGTH_LONG).show() },
    )
}

private fun sendRemoteAdminWithApproval(
    activity: FragmentActivity,
    target: ManagedTargetRecord,
    action: String,
    arg: String,
    onDone: () -> Unit,
) {
    val identity = ApproverCrypto.loadOrCreateIdentity(activity)
    val now = System.currentTimeMillis() / 1000L
    val expiresAt = now + 60L
    val nonce = ApproverCrypto.randomHex(8)
    val canonical = ApproverCrypto.canonicalAdminString(
        approverId = identity.approverId,
        targetDeviceId = target.deviceId,
        action = action,
        arg = arg,
        issuedAt = now,
        expiresAt = expiresAt,
        nonce = nonce,
    )
    ApproverCrypto.signWithApproval(
        activity = activity,
        title = "Confirm Remote Action",
        subtitle = "$action on ${target.deviceName}",
        payload = canonical.toByteArray(Charsets.UTF_8),
        onSigned = { sigB64, _, id ->
            val cmd = JSONObject().apply {
                put(
                    "claims",
                    JSONObject().apply {
                        put("approver_id", id.approverId)
                        put("target_device_id", target.deviceId)
                        put("action", action)
                        put("arg", arg)
                        put("issued_at", now)
                        put("expires_at", expiresAt)
                        put("nonce", nonce)
                    },
                )
                put("signature_b64", sigB64)
            }
            kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Main).launch {
                ControllerClient.sendAdminCommand(target, cmd)
                    .onSuccess {
                        Toast.makeText(activity, "Sent '$action' to ${target.deviceName}", Toast.LENGTH_SHORT).show()
                        onDone()
                    }
                    .onFailure { err ->
                        Toast.makeText(activity, "Command failed: ${err.message}", Toast.LENGTH_LONG).show()
                    }
            }
        },
        onError = { msg -> Toast.makeText(activity, msg, Toast.LENGTH_LONG).show() },
    )
}

private fun copyToClipboard(context: Context, text: String, label: String = "CLI command") {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText("papz-mobile $label", text))
    Toast.makeText(context, "Copied $label", Toast.LENGTH_SHORT).show()
}

private fun openDeveloperOptions(context: Context) {
    val intents = listOf(
        Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS),
        Intent(Settings.ACTION_SETTINGS),
    )
    for (intent in intents) {
        val ok = runCatching {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
        }.isSuccess
        if (ok) return
    }
}
